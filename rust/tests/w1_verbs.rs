#![forbid(unsafe_code)]

use goodfence_native::authority::FILES;
use goodfence_native::supervisor::{ChildSpec, run_child_with_deadline};
use goodfence_native::verbs::policy_status::{
    DriftRow, LocalPolicyPin, PIN_FILE, PinEntry, StatusCliAction, StatusOutput, USAGE,
    observe_root, parse_status_args, render_observation, render_refusal, status_for_os_args,
    status_for_path,
};
use goodfence_native::verbs::stop_aliases::{
    DEFAULT_TIMEOUT_S, MS_PER_SECOND, StopAliasArgs, StopAliasError, parse_stop_aliases_os,
    parse_timeout_seconds, seconds_to_ms,
};
#[cfg(unix)]
use goodfence_native::verbs::stop_aliases::{parse_repo_path_os, parse_timeout_seconds_os};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
#[cfg(unix)]
use std::ffi::OsStr;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

const DOC_BODIES: [&[u8]; 4] = [
    b"schema = 1\nmode = \"local\"\n",
    b"schema = 1\n",
    b"schema = 1\n",
    b"schema = 1\n",
];

static COUNTER: AtomicU64 = AtomicU64::new(0);
static CWD_LOCK: Mutex<()> = Mutex::new(());

struct TempRoot(PathBuf);

impl TempRoot {
    fn new(prefix: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "gf-w1-verbs-{prefix}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp root");
        #[cfg(unix)]
        let resolved = fs::canonicalize(&dir).expect("canonicalize temp root");
        #[cfg(not(unix))]
        let resolved = dir;
        Self(resolved)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        restore_writable(&self.0);
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(unix)]
fn restore_writable(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if meta.is_dir() {
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o755));
        if let Ok(entries) = fs::read_dir(path) {
            for entry in entries.flatten() {
                restore_writable(&entry.path());
            }
        }
    } else if meta.is_file() {
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o644));
    }
}

#[cfg(not(unix))]
fn restore_writable(_path: &Path) {}

struct CwdGuard(PathBuf);

impl CwdGuard {
    fn enter(target: &Path) -> Self {
        let prev = std::env::current_dir().expect("read cwd");
        std::env::set_current_dir(target).expect("set cwd");
        Self(prev)
    }
}

impl Drop for CwdGuard {
    fn drop(&mut self) {
        let _ = std::env::set_current_dir(&self.0);
    }
}

fn git_ok(cwd: &Path, args: &[&str]) {
    let spec = ChildSpec {
        exe: "git".into(),
        cwd: cwd.to_path_buf(),
        args: args.iter().map(|s| (*s).to_owned()).collect(),
        env_overrides: vec![
            ("GIT_CONFIG_NOSYSTEM".into(), "1".into()),
            (
                "GIT_CONFIG_GLOBAL".into(),
                cwd.join(".no-git-config").display().to_string(),
            ),
        ],
        stdout_limit: 1 << 20,
        stderr_limit: 1 << 20,
    };
    let out =
        run_child_with_deadline(&spec, Instant::now() + Duration::from_secs(15)).expect("run git");
    assert_eq!(
        out.exit_code,
        Some(0),
        "git {args:?} failed in {}: {}",
        cwd.display(),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn init_repo(root: &Path, with_commit: bool) {
    fs::create_dir_all(root).expect("create repo dir");
    git_ok(root, &["init", "-q", "-b", "main"]);
    if with_commit {
        fs::write(root.join("README.md"), b"fixture\n").expect("write readme");
        git_ok(root, &["add", "README.md"]);
        git_ok(
            root,
            &[
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.com",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-q",
                "-m",
                "seed",
            ],
        );
    }
}

fn write_docs_and_pin(root: &Path, docs: [Option<&[u8]>; 4]) -> serde_json::Value {
    let gf = root.join(".goodfence");
    fs::create_dir_all(&gf).expect("create .goodfence");
    let mut files = serde_json::Map::new();
    for (idx, rel) in FILES.iter().enumerate() {
        let name = rel.strip_prefix(".goodfence/").expect("prefix");
        let target = gf.join(name);
        let entry = match docs[idx] {
            Some(bytes) => {
                fs::write(&target, bytes).expect("write doc");
                serde_json::json!({
                    "present": true,
                    "mode": "100644",
                    "sha256": sha256_hex(bytes),
                })
            }
            None => {
                let _ = fs::remove_file(&target);
                serde_json::json!({
                    "present": false,
                    "mode": null,
                    "sha256": null,
                })
            }
        };
        files.insert((*rel).to_owned(), entry);
    }
    let pin = serde_json::json!({
        "schema": 1,
        "files": files,
    });
    let encoded = serde_json::to_vec_pretty(&pin).expect("encode pin");
    fs::write(root.join(".git").join(PIN_FILE), encoded).expect("write pin");
    pin
}

fn write_pin(root: &Path, value: &serde_json::Value) {
    let bytes = serde_json::to_vec_pretty(value).expect("encode pin");
    fs::write(root.join(".git").join(PIN_FILE), bytes).expect("write pin");
}

fn full_pin_json() -> serde_json::Value {
    let mut files = serde_json::Map::new();
    for (idx, rel) in FILES.iter().enumerate() {
        files.insert(
            (*rel).to_owned(),
            serde_json::json!({
                "present": true,
                "mode": "100644",
                "sha256": sha256_hex(DOC_BODIES[idx]),
            }),
        );
    }
    serde_json::json!({
        "schema": 1,
        "files": files,
    })
}

fn flip_last_nibble(hex: &str) -> String {
    let mut out = hex[..hex.len() - 1].to_owned();
    out.push(if hex.ends_with('0') { '1' } else { '0' });
    out
}

fn assert_refusal(out: &StatusOutput) {
    assert_eq!(out.exit_code, 2, "expected refusal exit 2, got {out:?}");
    assert!(out.stdout.is_empty(), "refusal must not write stdout: {out:?}");
    assert!(
        out.stderr.starts_with("goodfence policy status: refused "),
        "unexpected refusal stderr: {out:?}"
    );
    for forbidden in ["OK (", "DRIFT", "expected mode=", "no local policy pin"] {
        assert!(
            !out.stderr.contains(forbidden),
            "refusal leaked forbidden phrase `{forbidden}`: {out:?}"
        );
    }
}

fn snapshot_tree(root: &Path) -> BTreeMap<PathBuf, (String, u64, Vec<u8>)> {
    let mut out = BTreeMap::new();
    collect_tree(root, root, &mut out);
    out
}

fn collect_tree(
    base: &Path,
    dir: &Path,
    out: &mut BTreeMap<PathBuf, (String, u64, Vec<u8>)>,
) {
    for entry in fs::read_dir(dir).expect("read_dir") {
        let entry = entry.expect("dir entry");
        let path = entry.path();
        let rel = path.strip_prefix(base).expect("rel").to_path_buf();
        let meta = fs::symlink_metadata(&path).expect("lstat");
        if meta.file_type().is_symlink() {
            let target = fs::read_link(&path).expect("readlink");
            out.insert(
                rel,
                (
                    "symlink".to_owned(),
                    meta.len(),
                    target.to_string_lossy().as_bytes().to_vec(),
                ),
            );
        } else if meta.is_dir() {
            out.insert(rel, ("dir".to_owned(), 0, Vec::new()));
            collect_tree(base, &path, out);
        } else {
            let bytes = fs::read(&path).expect("read file");
            out.insert(rel, ("file".to_owned(), meta.len(), bytes));
        }
    }
}

#[test]
fn policy_status_all_ten_boundary_controls() {
    let temp = TempRoot::new("bounds");
    // Controls 1-4: each individually absent document after a pin row change.
    for missing_idx in 0..4 {
        let repo = temp.path().join(format!("missing-{missing_idx}"));
        init_repo(&repo, true);
        let mut docs = [
            Some(DOC_BODIES[0]),
            Some(DOC_BODIES[1]),
            Some(DOC_BODIES[2]),
            Some(DOC_BODIES[3]),
        ];
        docs[missing_idx] = None;
        write_docs_and_pin(&repo, docs);
        let mut full = full_pin_json();
        let row = full["files"][FILES[missing_idx]]
            .as_object_mut()
            .expect("row");
        if missing_idx == 0 {
            row.insert("mode".to_owned(), serde_json::json!("100755"));
        } else {
            let old = row["sha256"].as_str().expect("sha").to_owned();
            row.insert("sha256".to_owned(), serde_json::json!(flip_last_nibble(&old)));
        }
        write_pin(&repo, &full);
        assert_refusal(&status_for_path(repo.to_str().expect("utf8")));
    }

    // Control 5: complete valid checkout matches.
    let sample = temp.path().join("sample");
    init_repo(&sample, true);
    write_docs_and_pin(
        &sample,
        [
            Some(DOC_BODIES[0]),
            Some(DOC_BODIES[1]),
            Some(DOC_BODIES[2]),
            Some(DOC_BODIES[3]),
        ],
    );
    let expected_ok = format!(
        "goodfence policy status: OK (pin matches at {})\n",
        sample.join(".git").join(PIN_FILE).display()
    );
    let ok = status_for_path(sample.to_str().expect("utf8"));
    assert_eq!(ok.exit_code, 0, "stderr={}", ok.stderr);
    assert_eq!(ok.stdout, expected_ok);
    assert!(ok.stderr.is_empty());

    // Control 6: missing HEAD.
    let head = sample.join(".git/HEAD");
    let head_held = sample.join(".git/HEAD.held");
    fs::rename(&head, &head_held).expect("move HEAD");
    assert_refusal(&status_for_path(sample.to_str().expect("utf8")));

    // Control 7: malformed HEAD.
    fs::write(&head, b"unrecognized\n").expect("write bad HEAD");
    assert_refusal(&status_for_path(sample.to_str().expect("utf8")));

    // Control 8: symlinked HEAD.
    #[cfg(unix)]
    {
        fs::remove_file(&head).expect("rm bad HEAD");
        std::os::unix::fs::symlink("HEAD.held", &head).expect("symlink HEAD");
        assert_refusal(&status_for_path(sample.to_str().expect("utf8")));
    }
    let _ = fs::remove_file(&head);
    fs::rename(&head_held, &head).expect("restore HEAD");

    // Control 9: missing refs directory.
    let refs = sample.join(".git/refs");
    let refs_held = sample.join(".git/refs.held");
    fs::rename(&refs, &refs_held).expect("move refs");
    assert_refusal(&status_for_path(sample.to_str().expect("utf8")));
    fs::rename(&refs_held, &refs).expect("restore refs");

    // Control 10: restored checkout matches again.
    let ok_again = status_for_path(sample.to_str().expect("utf8"));
    assert_eq!(ok_again, ok);

    // Extra unborn/detached/objects boundary checks.
    let objects = sample.join(".git/objects");
    let objects_held = sample.join(".git/objects.held");
    fs::rename(&objects, &objects_held).expect("move objects");
    assert_refusal(&status_for_path(sample.to_str().expect("utf8")));
    fs::rename(&objects_held, &objects).expect("restore objects");

    let saved_head = fs::read(&head).expect("read HEAD");
    fs::write(&head, b"ref: refs/heads/\n").expect("empty unborn");
    assert_refusal(&status_for_path(sample.to_str().expect("utf8")));
    fs::write(&head, b"ref: refs/heads/../escape\n").expect("dotdot unborn");
    assert_refusal(&status_for_path(sample.to_str().expect("utf8")));
    fs::write(&head, saved_head).expect("restore HEAD");

    let unborn = temp.path().join("unborn");
    init_repo(&unborn, false);
    write_docs_and_pin(
        &unborn,
        [
            Some(DOC_BODIES[0]),
            Some(DOC_BODIES[1]),
            Some(DOC_BODIES[2]),
            Some(DOC_BODIES[3]),
        ],
    );
    let unborn_out = status_for_path(unborn.to_str().expect("utf8"));
    assert_eq!(unborn_out.exit_code, 0, "stderr={}", unborn_out.stderr);
    assert!(unborn_out.stderr.is_empty());

    let detached = temp.path().join("detached");
    init_repo(&detached, true);
    git_ok(&detached, &["checkout", "-q", "--detach", "HEAD"]);
    write_docs_and_pin(
        &detached,
        [
            Some(DOC_BODIES[0]),
            Some(DOC_BODIES[1]),
            Some(DOC_BODIES[2]),
            Some(DOC_BODIES[3]),
        ],
    );
    let detached_out = status_for_path(detached.to_str().expect("utf8"));
    assert_eq!(detached_out.exit_code, 0, "stderr={}", detached_out.stderr);
    assert!(detached_out.stderr.is_empty());
}

#[test]
fn policy_status_unborn_survives_stale_refs_and_objects_directory_timestamps() {
    let temp = TempRoot::new("stale-dirs");
    let stale = temp.path().join("unborn-stale");
    init_repo(&stale, false);
    write_docs_and_pin(
        &stale,
        [
            Some(DOC_BODIES[0]),
            Some(DOC_BODIES[1]),
            Some(DOC_BODIES[2]),
            Some(DOC_BODIES[3]),
        ],
    );
    // Advance clock and mutate inside refs/ and objects/ without opening them
    // directly so Windows NTFS leaves stale $FILE_NAME timestamps in .git/.
    std::thread::sleep(Duration::from_millis(30));
    fs::create_dir(stale.join(".git/refs/stale-tick")).expect("create refs child");
    fs::create_dir(stale.join(".git/objects/stale-tick")).expect("create objects child");

    let out = status_for_path(stale.to_str().expect("utf8"));
    assert_eq!(out.exit_code, 0, "stderr={}", out.stderr);
    assert!(out.stderr.is_empty());

    // Negative control: replacing refs with a regular file must still refuse.
    let refs = stale.join(".git/refs");
    let refs_held = stale.join(".git/refs.held");
    fs::rename(&refs, &refs_held).expect("move refs");
    fs::write(&refs, b"not a directory\n").expect("write refs file");
    assert_refusal(&status_for_path(stale.to_str().expect("utf8")));
    fs::remove_file(&refs).expect("remove refs file");
    fs::rename(&refs_held, &refs).expect("restore refs");
}

#[test]
fn policy_status_equal_and_drift_rendering() {
    let temp = TempRoot::new("drift");
    let repo = temp.path().join("parcel");
    let decoy = temp.path().join("nearby");
    init_repo(&repo, true);
    init_repo(&decoy, true);
    let base_pin = write_docs_and_pin(
        &repo,
        [
            Some(DOC_BODIES[0]),
            Some(DOC_BODIES[1]),
            Some(DOC_BODIES[2]),
            Some(DOC_BODIES[3]),
        ],
    );
    write_docs_and_pin(
        &decoy,
        [
            Some(DOC_BODIES[0]),
            Some(DOC_BODIES[1]),
            Some(DOC_BODIES[2]),
            Some(DOC_BODIES[3]),
        ],
    );

    // Compact JSON format still matches.
    fs::write(
        repo.join(".git").join(PIN_FILE),
        serde_json::to_vec(&base_pin).expect("compact"),
    )
    .expect("write compact");
    let ok = status_for_path(repo.to_str().expect("utf8"));
    assert_eq!(ok.exit_code, 0, "stderr={}", ok.stderr);
    assert_eq!(
        ok.stdout,
        format!(
            "goodfence policy status: OK (pin matches at {})\n",
            repo.join(".git").join(PIN_FILE).display()
        )
    );
    assert!(ok.stderr.is_empty());

    // Relative root and explicit `.` under CWD lock.
    {
        let _guard = CWD_LOCK.lock().expect("cwd lock");
        let _cwd = CwdGuard::enter(temp.path());
        let rel_out = status_for_path("parcel");
        assert_eq!(rel_out.exit_code, 0);
        assert!(rel_out.stdout.contains("OK (pin matches at "));
        let _cwd_repo = CwdGuard::enter(&repo);
        let dot_out = status_for_path(".");
        assert_eq!(dot_out.exit_code, 0);
        assert!(dot_out.stdout.contains("OK (pin matches at "));
        let decoy_cwd = status_for_path(decoy.to_str().expect("utf8"));
        assert_eq!(decoy_cwd.exit_code, 0);
        assert!(
            decoy_cwd.stdout.contains(
                &Path::new("nearby")
                    .join(".git")
                    .join(PIN_FILE)
                    .display()
                    .to_string()
            )
        );
    }

    // Mode flips on all 4 files.
    for (idx, rel) in FILES.iter().enumerate() {
        let mut pin = base_pin.clone();
        pin["files"][*rel]["mode"] = serde_json::json!("100755");
        write_pin(&repo, &pin);
        let out = status_for_path(repo.to_str().expect("utf8"));
        let sha12 = &sha256_hex(DOC_BODIES[idx])[..12];
        assert_eq!(out.exit_code, 1);
        assert!(out.stderr.is_empty());
        assert_eq!(
            out.stdout,
            format!(
                "goodfence policy status: DRIFT (1 file(s) differ from pin)\n  - {rel}: expected mode=100755 sha={sha12}, actual mode=100644 sha={sha12}\n"
            )
        );
    }

    // Last-nibble digest flips on all 4 files (12-char prefix stays equal!).
    for (idx, rel) in FILES.iter().enumerate() {
        let mut pin = base_pin.clone();
        let old = pin["files"][*rel]["sha256"].as_str().expect("sha").to_owned();
        pin["files"][*rel]["sha256"] = serde_json::json!(flip_last_nibble(&old));
        write_pin(&repo, &pin);
        let out = status_for_path(repo.to_str().expect("utf8"));
        let sha12 = &sha256_hex(DOC_BODIES[idx])[..12];
        assert_eq!(out.exit_code, 1);
        assert!(out.stderr.is_empty());
        assert_eq!(
            out.stdout,
            format!(
                "goodfence policy status: DRIFT (1 file(s) differ from pin)\n  - {rel}: expected mode=100644 sha={sha12}, actual mode=100644 sha={sha12}\n"
            )
        );
    }

    // All four differing together stay ordered canonically by FILES.
    let mut all_four = base_pin.clone();
    for rel in FILES.iter().rev() {
        let old = all_four["files"][*rel]["sha256"]
            .as_str()
            .expect("sha")
            .to_owned();
        all_four["files"][*rel]["sha256"] = serde_json::json!(flip_last_nibble(&old));
    }
    write_pin(&repo, &all_four);
    let out = status_for_path(repo.to_str().expect("utf8"));
    assert_eq!(out.exit_code, 1);
    let mut expected = "goodfence policy status: DRIFT (4 file(s) differ from pin)\n".to_owned();
    for (idx, rel) in FILES.iter().enumerate() {
        let sha12 = &sha256_hex(DOC_BODIES[idx])[..12];
        expected.push_str(&format!(
            "  - {rel}: expected mode=100644 sha={sha12}, actual mode=100644 sha={sha12}\n"
        ));
    }
    assert_eq!(out.stdout, expected);
    assert!(out.stderr.is_empty());

    // Pure renderer helpers remain decoupled from filesystem state.
    write_pin(&repo, &base_pin);
    let obs = observe_root(&repo).expect("observe");
    assert_eq!(render_observation(&obs).exit_code, 0);
    let refusal = render_refusal("bad\nreason");
    assert_eq!(refusal.exit_code, 2);
    assert_eq!(refusal.stderr, "goodfence policy status: refused bad\\nreason\n");
    let _unused: Option<DriftRow> = None;
    let _entry_summary = PinEntry {
        present: false,
        mode: None,
        sha256: None,
    }
    .summary();
    assert_eq!(_entry_summary, "mode=None sha=absent");
}

#[test]
fn policy_status_deliberate_refusals_and_strict_decode() {
    let temp = TempRoot::new("refuse");
    let repo = temp.path().join("supplement");
    let decoy = temp.path().join("decoy");
    init_repo(&repo, true);
    init_repo(&decoy, true);
    let base_pin = write_docs_and_pin(
        &repo,
        [
            Some(DOC_BODIES[0]),
            Some(DOC_BODIES[1]),
            Some(DOC_BODIES[2]),
            Some(DOC_BODIES[3]),
        ],
    );
    write_docs_and_pin(
        &decoy,
        [
            Some(DOC_BODIES[0]),
            Some(DOC_BODIES[1]),
            Some(DOC_BODIES[2]),
            Some(DOC_BODIES[3]),
        ],
    );
    let pin_path = repo.join(".git").join(PIN_FILE);
    let original = fs::read(&pin_path).expect("read original pin");
    let original_str = std::str::from_utf8(&original).expect("utf8 pin");

    // Malformed strict JSON payloads.
    let mut absent = base_pin.clone();
    absent["files"][FILES[3]] = serde_json::json!({"present": false, "mode": null, "sha256": null});
    let mut missing_mode = base_pin.clone();
    missing_mode["files"][FILES[0]]
        .as_object_mut()
        .expect("obj")
        .remove("mode");
    let mut missing_entry = base_pin.clone();
    missing_entry["files"]
        .as_object_mut()
        .expect("obj")
        .remove(FILES[3]);
    let mut bad_mode = base_pin.clone();
    bad_mode["files"][FILES[0]]["mode"] = serde_json::json!("100777");
    let mut bad_hash = base_pin.clone();
    let old_hash = bad_hash["files"][FILES[0]]["sha256"]
        .as_str()
        .expect("sha")
        .to_owned();
    bad_hash["files"][FILES[0]]["sha256"] = serde_json::json!(format!("z{}", &old_hash[1..]));
    let mut upper_hash = base_pin.clone();
    upper_hash["files"][FILES[0]]["sha256"] = serde_json::json!(old_hash.to_ascii_uppercase());
    let mut num_present = base_pin.clone();
    num_present["files"][FILES[0]]["present"] = serde_json::json!(1);

    let key0 = serde_json::to_string(FILES[0]).expect("key0");
    let dup_file = original_str.replace(&format!("{key0}:"), &format!("{key0}: {{}}, {key0}:"));
    let dup_schema = original_str.replace("\"schema\": 1", "\"schema\": 1, \"schema\": 1");
    let dup_present =
        original_str.replace("\"present\": true", "\"present\": true, \"present\": true");

    let bad_payloads: Vec<Vec<u8>> = vec![
        serde_json::to_vec(&serde_json::json!({"files": base_pin["files"]})).expect("enc"),
        serde_json::to_vec(&serde_json::json!({"schema": 2, "files": base_pin["files"]}))
            .expect("enc"),
        serde_json::to_vec(&serde_json::json!({"schema": true, "files": base_pin["files"]}))
            .expect("enc"),
        serde_json::to_vec(&serde_json::json!({"schema": 1.0, "files": base_pin["files"]}))
            .expect("enc"),
        serde_json::to_vec(&serde_json::json!({"schema": 1, "files": base_pin["files"], "extra": 1}))
            .expect("enc"),
        dup_schema.into_bytes(),
        dup_file.into_bytes(),
        dup_present.into_bytes(),
        serde_json::to_vec(&num_present).expect("enc"),
        serde_json::to_vec(&bad_mode).expect("enc"),
        serde_json::to_vec(&bad_hash).expect("enc"),
        serde_json::to_vec(&upper_hash).expect("enc"),
        serde_json::to_vec(&absent).expect("enc"),
        serde_json::to_vec(&missing_mode).expect("enc"),
        serde_json::to_vec(&missing_entry).expect("enc"),
        b"{".to_vec(),
        Vec::new(),
        [original.as_slice(), b"{}"].concat(),
        serde_json::to_vec(&serde_json::json!([base_pin["files"], 1])).expect("enc"),
    ];

    for payload in &bad_payloads {
        fs::write(&pin_path, payload).expect("write bad payload");
        assert_refusal(&status_for_path(repo.to_str().expect("utf8")));
        if payload != &serde_json::to_vec(&absent).expect("enc") {
            assert!(
                LocalPolicyPin::decode_strict(payload).is_err(),
                "decoder accepted malformed payload"
            );
        }
    }
    assert!(LocalPolicyPin::decode_strict(&original).is_ok());

    // Missing pin.
    fs::remove_file(&pin_path).expect("rm pin");
    assert_refusal(&status_for_path(repo.to_str().expect("utf8")));

    // Symlinked pin and hard-linked pin.
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(decoy.join(".git").join(PIN_FILE), &pin_path)
            .expect("symlink pin");
        assert_refusal(&status_for_path(repo.to_str().expect("utf8")));
        fs::remove_file(&pin_path).expect("rm symlink pin");

        fs::hard_link(decoy.join(".git").join(PIN_FILE), &pin_path).expect("hardlink pin");
        assert_refusal(&status_for_path(repo.to_str().expect("utf8")));
        fs::remove_file(&pin_path).expect("rm hardlink pin");
    }

    // Hard-linked policy document.
    fs::write(&pin_path, &original).expect("restore pin");
    #[cfg(unix)]
    {
        let doc = repo.join(".goodfence/config.toml");
        let extra = temp.path().join("config-hardlink");
        fs::hard_link(&doc, &extra).expect("hardlink doc");
        assert_refusal(&status_for_path(repo.to_str().expect("utf8")));
        fs::remove_file(&extra).expect("rm doc hardlink");
    }

    // Case-clashing pin file: test uppercase-only replacement on every filesystem
    // (works on both case-sensitive Linux and case-insensitive NTFS/APFS) plus
    // simultaneous dual-entry clash on Linux.
    let folded = pin_path.with_file_name(PIN_FILE.to_ascii_uppercase());
    #[cfg(target_os = "linux")]
    {
        fs::write(&folded, &original).expect("write upper pin");
        assert_refusal(&status_for_path(repo.to_str().expect("utf8")));
        fs::remove_file(&folded).expect("rm upper pin");
    }
    #[cfg(not(target_os = "linux"))]
    {
        fs::remove_file(&pin_path).expect("rm lower pin");
        fs::write(&folded, &original).expect("write upper pin");
        assert_refusal(&status_for_path(repo.to_str().expect("utf8")));
        fs::remove_file(&folded).expect("rm upper pin");
        fs::write(&pin_path, &original).expect("restore lower pin");
    }

    // Restored pin works.
    assert_eq!(status_for_path(repo.to_str().expect("utf8")).exit_code, 0);

    // Structural checkout refusals.
    assert_refusal(&status_for_path(temp.path().join("nowhere").to_str().expect("utf8")));
    let plain = temp.path().join("plain");
    fs::create_dir_all(&plain).expect("plain dir");
    assert_refusal(&status_for_path(plain.to_str().expect("utf8")));

    let pkg = repo.join("pkg");
    fs::create_dir_all(&pkg).expect("pkg");
    assert_refusal(&status_for_path(pkg.to_str().expect("utf8")));
    assert_refusal(&status_for_path(pkg.join("..").to_str().expect("utf8")));

    let nested = decoy.join("nested");
    init_repo(&nested, true);
    write_docs_and_pin(
        &nested,
        [
            Some(DOC_BODIES[0]),
            Some(DOC_BODIES[1]),
            Some(DOC_BODIES[2]),
            Some(DOC_BODIES[3]),
        ],
    );
    assert_refusal(&status_for_path(nested.to_str().expect("utf8")));

    #[cfg(unix)]
    {
        let tab_repo = temp.path().join("tab\tname");
        init_repo(&tab_repo, true);
        write_docs_and_pin(
            &tab_repo,
            [
                Some(DOC_BODIES[0]),
                Some(DOC_BODIES[1]),
                Some(DOC_BODIES[2]),
                Some(DOC_BODIES[3]),
            ],
        );
        assert_refusal(&status_for_path(tab_repo.to_str().expect("utf8")));
    }

    #[cfg(unix)]
    {
        let alias = temp.path().join("alias");
        std::os::unix::fs::symlink(&repo, &alias).expect("symlink repo");
        assert_refusal(&status_for_path(alias.to_str().expect("utf8")));

        // Raw non-UTF-8 argv rejected.
        use std::os::unix::ffi::OsStrExt;
        let raw_out = status_for_os_args(&[
            OsString::from("policy"),
            OsString::from("status"),
            OsString::from("--root"),
            OsStr::from_bytes(b"/tmp/raw_\xff").to_os_string(),
        ]);
        assert_refusal(&raw_out);
        assert!(raw_out.stderr.contains("UTF-8"));
    }

    // Separate git dir and linked worktree refused.
    let separate = temp.path().join("separate");
    let separate_git = temp.path().join("separate.git");
    fs::create_dir_all(&separate).expect("separate dir");
    git_ok(
        &separate,
        &[
            "init",
            "-q",
            "-b",
            "main",
            "--separate-git-dir",
            separate_git.to_str().expect("utf8"),
        ],
    );
    assert_refusal(&status_for_path(separate.to_str().expect("utf8")));

    let linked = temp.path().join("linked");
    git_ok(
        &repo,
        &[
            "worktree",
            "add",
            "-q",
            "--detach",
            linked.to_str().expect("utf8"),
            "HEAD",
        ],
    );
    assert_refusal(&status_for_path(linked.to_str().expect("utf8")));
}

#[test]
fn policy_status_cli_classification() {
    let s = |vals: &[&str]| vals.iter().map(|v| (*v).to_owned()).collect::<Vec<_>>();
    assert_eq!(parse_status_args(&s(&["policy", "status", "-h"])), StatusCliAction::Help);
    assert_eq!(parse_status_args(&s(&["policy", "status", "--help"])), StatusCliAction::Help);
    assert_eq!(
        parse_status_args(&s(&["policy", "status", "--root", "/tmp/r"])),
        StatusCliAction::Run("/tmp/r")
    );
    assert_eq!(
        parse_status_args(&s(&["policy", "status", "--root=/tmp/r"])),
        StatusCliAction::Run("/tmp/r")
    );
    assert_eq!(
        parse_status_args(&s(&["policy", "observe"])),
        StatusCliAction::Unsupported("policy")
    );
    for bad in [
        &["policy"][..],
        &["policy", "status"],
        &["policy", "status", "--json"],
        &["policy", "status", "--root"],
        &["policy", "status", "--root="],
        &["policy", "status", "--repo", "/tmp/r"],
        &["policy", "status", "surprise"],
        &["policy", "status", "--help", "extra"],
        &["policy", "status", "--root", "/tmp/a", "--root", "/tmp/b"],
        &["policy", "status", "--root", "/tmp/a", "extra"],
    ] {
        assert_eq!(parse_status_args(&s(bad)), StatusCliAction::Usage, "{bad:?}");
    }
    let help = status_for_os_args(&[
        OsString::from("policy"),
        OsString::from("status"),
        OsString::from("--help"),
    ]);
    assert_eq!(help.exit_code, 0);
    assert_eq!(help.stdout, format!("{USAGE}\n"));
    assert!(help.stderr.is_empty());
}

#[test]
fn policy_status_readonly_zero_write_proof() {
    let temp = TempRoot::new("ro");
    let repo = temp.path().join("ro-repo");
    init_repo(&repo, true);
    let base_pin = write_docs_and_pin(
        &repo,
        [
            Some(DOC_BODIES[0]),
            Some(DOC_BODIES[1]),
            Some(DOC_BODIES[2]),
            Some(DOC_BODIES[3]),
        ],
    );
    #[cfg(unix)]
    fn make_readonly(path: &Path) {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::symlink_metadata(path).expect("lstat");
        if meta.is_dir() {
            for entry in fs::read_dir(path).expect("read_dir") {
                make_readonly(&entry.expect("entry").path());
            }
            fs::set_permissions(path, fs::Permissions::from_mode(0o555)).expect("chmod dir");
        } else if meta.is_file() {
            fs::set_permissions(path, fs::Permissions::from_mode(0o444)).expect("chmod file");
        }
    }

    let before = snapshot_tree(&repo);
    #[cfg(unix)]
    make_readonly(&repo);
    let out = status_for_path(repo.to_str().expect("utf8"));
    assert_eq!(out.exit_code, 0, "stderr={}", out.stderr);
    assert!(out.stdout.contains("OK (pin matches at "));
    assert!(out.stderr.is_empty());
    assert_eq!(before, snapshot_tree(&repo));

    // Also verify drift path makes zero writes under read-only permissions.
    restore_writable(&repo);
    let mut drifted = base_pin;
    drifted["files"][FILES[0]]["mode"] = serde_json::json!("100755");
    write_pin(&repo, &drifted);
    let before_drift = snapshot_tree(&repo);
    #[cfg(unix)]
    make_readonly(&repo);
    let drift_out = status_for_path(repo.to_str().expect("utf8"));
    assert_eq!(drift_out.exit_code, 1);
    assert!(drift_out.stdout.contains("DRIFT (1 file(s) differ from pin)"));
    assert!(drift_out.stderr.is_empty());
    assert_eq!(before_drift, snapshot_tree(&repo));
}

#[test]
fn stop_aliases_positive_and_negative_controls() {
    assert_eq!(DEFAULT_TIMEOUT_S, 20);
    assert_eq!(MS_PER_SECOND, 1_000);
    assert_eq!(seconds_to_ms(1), Ok(1_000));
    assert_eq!(seconds_to_ms(u64::MAX / 1_000), Ok((u64::MAX / 1_000) * 1_000));
    assert_eq!(seconds_to_ms(0), Err(StopAliasError::TimeoutZero));
    assert_eq!(
        seconds_to_ms((u64::MAX / 1_000) + 1),
        Err(StopAliasError::TimeoutOverflow)
    );

    assert_eq!(parse_timeout_seconds("1"), Ok(1_000));
    assert_eq!(parse_timeout_seconds("20"), Ok(20_000));
    assert_eq!(
        parse_timeout_seconds(&format!("{}", u64::MAX / 1_000)),
        Ok((u64::MAX / 1_000) * 1_000)
    );
    assert_eq!(parse_timeout_seconds("0"), Err(StopAliasError::TimeoutZero));
    assert_eq!(parse_timeout_seconds("000"), Err(StopAliasError::TimeoutZero));
    assert_eq!(
        parse_timeout_seconds(&format!("{}", (u64::MAX / 1_000) + 1)),
        Err(StopAliasError::TimeoutOverflow)
    );
    assert_eq!(
        parse_timeout_seconds("99999999999999999999999999"),
        Err(StopAliasError::TimeoutOverflow)
    );
    for invalid in [
        "-1", "-0", "+5", "NaN", "nan", "inf", "-inf", "1.5", "20.0", "1e3", " 5", "5 ", "abc",
    ] {
        assert_eq!(
            parse_timeout_seconds(invalid),
            Err(StopAliasError::InvalidTimeout(invalid.to_owned())),
            "input={invalid:?}"
        );
    }
    assert_eq!(
        parse_timeout_seconds(""),
        Err(StopAliasError::EmptyValue("--timeout"))
    );

    assert_eq!(
        parse_stop_aliases_os(["--repo", "/tmp/work", "--timeout", "15"]),
        Ok(StopAliasArgs {
            root: Some(PathBuf::from("/tmp/work")),
            deadline_ms: Some(15_000),
            root_explicit: true,
        })
    );
    assert_eq!(
        parse_stop_aliases_os(["--repo=/tmp/work", "--timeout=45"]),
        Ok(StopAliasArgs {
            root: Some(PathBuf::from("/tmp/work")),
            deadline_ms: Some(45_000),
            root_explicit: true,
        })
    );
    assert_eq!(
        parse_stop_aliases_os(["--root", "/tmp/work", "--deadline-ms", "0"]),
        Ok(StopAliasArgs {
            root: Some(PathBuf::from("/tmp/work")),
            deadline_ms: Some(0),
            root_explicit: true,
        })
    );

    assert_eq!(
        parse_stop_aliases_os(["--repo"]),
        Err(StopAliasError::MissingValue("--repo"))
    );
    assert_eq!(
        parse_stop_aliases_os(["--repo", "--timeout"]),
        Err(StopAliasError::MissingValue("--repo"))
    );
    assert_eq!(
        parse_stop_aliases_os(["--repo="]),
        Err(StopAliasError::EmptyValue("--repo"))
    );
    assert_eq!(
        parse_stop_aliases_os(["--repo", "/a", "--repo", "/b"]),
        Err(StopAliasError::DuplicateFlag("--repo"))
    );
    assert_eq!(
        parse_stop_aliases_os(["--repo", "/a", "--root", "/b"]),
        Err(StopAliasError::ConflictingFlags("cannot combine --repo and --root"))
    );
    assert_eq!(
        parse_stop_aliases_os(["--timeout", "5", "--timeout", "6"]),
        Err(StopAliasError::DuplicateFlag("--timeout"))
    );
    assert_eq!(
        parse_stop_aliases_os(["--timeout", "5", "--deadline-ms", "5000"]),
        Err(StopAliasError::ConflictingFlags(
            "cannot combine --timeout and --deadline-ms"
        ))
    );
    assert_eq!(
        parse_stop_aliases_os(["--bogus"]),
        Err(StopAliasError::UnknownFlag("--bogus".to_owned()))
    );

    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        assert_eq!(
            parse_timeout_seconds_os(OsStr::from_bytes(b"\xff")),
            Err(StopAliasError::NonUtf8("--timeout"))
        );
        assert_eq!(
            parse_repo_path_os(OsStr::from_bytes(b"bad\x80path")),
            Err(StopAliasError::NonUtf8("--repo"))
        );
        assert_eq!(
            parse_stop_aliases_os([
                OsStr::from_bytes(b"--repo"),
                OsStr::from_bytes(b"bad\xff"),
            ]),
            Err(StopAliasError::NonUtf8("argv"))
        );
    }
}

fn hook_cli(cwd: &Path, args: &[&str]) -> (i32, Vec<u8>, String) {
    let spec = ChildSpec {
        exe: env!("CARGO_BIN_EXE_goodfence").into(),
        cwd: cwd.to_owned(),
        args: std::iter::once("hook")
            .chain(args.iter().copied())
            .map(str::to_owned)
            .collect(),
        env_overrides: vec![],
        stdout_limit: 4096,
        stderr_limit: 4096,
    };
    let out = run_child_with_deadline(&spec, Instant::now() + Duration::from_secs(15)).unwrap();
    (out.exit_code.unwrap(), out.stdout, String::from_utf8(out.stderr).unwrap())
}

#[test]
fn stop_cli_aliases_select_the_same_root_and_keep_host_options() {
    let temp = TempRoot::new("stop-cli");
    let run = |args: &[&str]| hook_cli(temp.path(), args);
    let clean = run(&["stop", "--root", ".", "--deadline-ms", "5000"]);
    assert_eq!(clean, (0, vec![], String::new()));
    assert_eq!(run(&["stop", "--repo", ".", "--no-cache", "--timeout", "5"]), clean);
    let missing = run(&["stop", "--root", "missing", "--host", "codex"]);
    assert_eq!(missing.0, 0);
    let halt: serde_json::Value = serde_json::from_slice(&missing.1).unwrap();
    assert_eq!(halt["continue"], false);
    assert_eq!(run(&["stop", "--timeout=5", "--host", "codex", "--repo=missing"]), missing);
}

#[test]
fn stop_cli_refuses_conflicts_and_bad_values_before_host_delivery() {
    let temp = TempRoot::new("stop-refusals");
    for (args, diagnostic) in [
        (&["stop", "--repo", ".", "--root", "."][..], "cannot combine"),
        (&["stop", "--timeout", "5", "--deadline-ms", "5000"], "cannot combine"),
        (&["stop", "--timeout=5", "--timeout", "5"], "duplicate"),
        (&["stop", "--repo", "--no-cache"], "missing value"),
        (&["stop", "--host", "codex", "--timeout", "0"], "greater than zero"),
        (&["stop", "--timeout=18446744073709552"], "overflows"),
        (&["stop-config", "--host", "codex", "--repo", "."], "unsupported"),
    ] {
        let (code, stdout, stderr) = hook_cli(temp.path(), args);
        assert_eq!(code, 2, "{args:?}");
        assert!(stdout.is_empty() && stderr.contains(diagnostic), "{args:?}: {stderr}");
    }
}
