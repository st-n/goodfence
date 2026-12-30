#![forbid(unsafe_code)]
//! Standalone integration tests for the K11 schema-1 four-document local authority module.

use goodfence_native::{
    authority::{
        FILES,
        local::{
            Change, FileState, LocalMismatch, LocalPin, LocalSnapshot, LocalStatus, Observation,
            PinError, StoredPin, Worktree, WorktreeInspection,
        },
    },
    supervisor::{ChildSpec, run_child_with_deadline},
    types::{ErrorKind, FenceError, FileIdentity},
};
#[cfg(unix)]
use goodfence_native::authority::local::PinSlotKind;
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU32, Ordering},
    time::{Duration, Instant},
};

const CONFIG: &[u8] = "# cafe\u{301} 🦊\r\n".as_bytes();
const BASELINE: &[u8] = b"schema=1\ndetector=\"goodfence/2\"\n";
const VARIANTS: &[u8] = b"schema=1\n";
const LOCAL: &[u8] = b"schema=1\r\nmode=\"local\"\r\ntarget=\"topic/main\"\r\n";
const LOCAL_DIGEST: &str = "bfd384d0b9ebdce10bc32ab92716053d91462c58eb81d31e364771716516ccef";
const PIN_NAME: &str = "goodfence-policy-pin.json";

// Python json.dumps(indent=2, sort_keys=True) + LF, with sha256sum of each raw input.
const BEFORE: &str = r#"{
  "files": {
    ".goodfence/baseline.toml": {
      "mode": "100644",
      "present": true,
      "sha256": "3f088af60158f24ee7c001e8cdfdd6f970d1f7c9dd8216a7593fd4e61153f634"
    },
    ".goodfence/config.toml": {
      "mode": "100644",
      "present": true,
      "sha256": "cbbacd166fcf16494b096ab052365b06d6cae9bcaad49b3163c452980888bbdd"
    },
    ".goodfence/variants.toml": {
      "mode": null,
      "present": false,
      "sha256": null
    },
    ".goodfence/waivers.toml": {
      "mode": "100644",
      "present": true,
      "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    }
  },
  "schema": 1
}
"#;

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn regular(bytes: &[u8]) -> FileState<'_> {
    FileState::Regular {
        bytes,
        executable: false,
    }
}

fn after_pin() -> LocalPin {
    LocalPin::snapshot([
        regular("# cafe\u{301} 🦊\n".as_bytes()),
        FileState::Regular {
            bytes: BASELINE,
            executable: true,
        },
        regular(b"schema=1\r\n"),
        FileState::VerifiedAbsent,
    ])
}

fn obs(bytes: &[u8], file_id: u128, mode: u32) -> Observation {
    Observation::Present {
        bytes: bytes.to_vec(),
        identity: FileIdentity {
            volume_id: 1,
            file_id,
            change_time_ns: 2,
            mtime_ns: 3,
            size: bytes.len() as u64,
            mode,
        },
    }
}

fn sample_observations() -> [Observation; FILES.len()] {
    [
        obs(LOCAL, 10, 0o100644),
        obs(BASELINE, 11, 0o100755),
        Observation::VerifiedAbsent,
        obs(b"", 13, 0o100644),
    ]
}

fn reordered_json(canonical: &[u8]) -> Vec<u8> {
    let doc: serde_json::Value = serde_json::from_slice(canonical).unwrap();
    let entries = FILES.map(|path| {
        let entry = &doc["files"][path];
        format!(
            r#""{path}":{{"sha256":{},"present":{},"mode":{}}}"#,
            serde_json::to_string(&entry["sha256"]).unwrap(),
            entry["present"],
            serde_json::to_string(&entry["mode"]).unwrap(),
        )
    });
    format!(r#"{{"schema":1,"files":{{{}}}}}"#, entries.join(",")).into_bytes()
}

#[test]
fn k11_python_bytes_distinguish_empty_absent_and_raw_encodings() {
    let pin = LocalPin::snapshot([
        regular(CONFIG),
        regular(BASELINE),
        FileState::VerifiedAbsent,
        regular(b""),
    ]);
    assert_eq!(pin.encode().unwrap(), BEFORE.as_bytes());
    let decoded = LocalPin::decode(BEFORE.as_bytes()).unwrap();
    assert!(decoded.verify(&pin, &FILES).unwrap().is_empty());

    let other = LocalPin::snapshot([
        regular("# café 🦊\r\n".as_bytes()),
        regular(BASELINE),
        FileState::Symlink,
        FileState::Other,
    ]);
    let encoded = other.encode().unwrap();
    let data: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
    assert_eq!(
        data["files"][FILES[0]]["sha256"],
        "6057db3260d01cbdf69b7d8af005da511b12f304763eec6b6373814870e75d88"
    );
    for (path, mode) in [(FILES[2], "120000"), (FILES[3], "other")] {
        assert_eq!(
            data["files"][path],
            serde_json::json!({"mode": mode, "present": true, "sha256": null})
        );
    }
    let recorded = LocalPin::decode(&encoded).unwrap();
    assert!(recorded.verify(&other, &FILES).unwrap().is_empty());
}

#[test]
fn k11_drift_compares_full_identity_and_reports_python_summaries() {
    let pin = LocalPin::decode(BEFORE.as_bytes()).unwrap();
    let drift = pin.verify(&after_pin(), &FILES).unwrap();
    assert_eq!(drift.len(), 4);
    for (finding, path) in drift.iter().zip(FILES) {
        assert!(finding.hard());
        assert_eq!(finding.rule, "goodfence-policy-drift");
        assert_eq!(finding.file, path);
        assert_eq!(finding.symbol, path);
        assert_eq!(finding.anchor, format!("{path}\0{path}"));
    }
    assert_eq!(drift[0].expected, "mode=100644 sha=cbbacd166fcf");
    assert_eq!(drift[0].actual, "mode=100644 sha=e24d1a0f6b84");
    assert_eq!(drift[1].actual, "mode=100755 sha=3f088af60158");
    assert_eq!(drift[2].expected, "mode=None sha=absent");
    assert_eq!(drift[3].actual, "mode=None sha=absent");

    let selected = pin.verify(&after_pin(), &[FILES[2], FILES[0]]).unwrap();
    assert_eq!(selected, [drift[2].clone(), drift[0].clone()]);

    let tail = BEFORE.replace("0888bbdd", "0888bbde");
    let changed = LocalPin::decode(tail.as_bytes()).unwrap();
    assert_eq!(pin.verify(&changed, &FILES).unwrap().len(), 1);
}

fn permutations(selected: &mut Vec<&'static str>, n: usize, bytes: &mut Vec<u8>) {
    if selected.len() < n {
        for path in FILES {
            if !selected.contains(&path) {
                selected.push(path);
                permutations(selected, n, bytes);
                selected.pop();
            }
        }
        return;
    }
    let pin = LocalPin::decode(BEFORE.as_bytes()).unwrap();
    let current = after_pin();
    let updated = pin.updated(&current, selected).unwrap();
    let encoded = updated.encode().unwrap();
    bytes.extend(&encoded);
    let decoded = LocalPin::decode(&encoded).unwrap();
    assert!(decoded.verify(&current, selected).unwrap().is_empty());
    let drift = decoded.verify(&current, &FILES).unwrap();
    let unchanged = FILES.into_iter().filter(|path| !selected.contains(path));
    assert!(drift.iter().map(|f| f.file.as_str()).eq(unchanged));
}

#[test]
fn k11_partial_updates_preserve_every_unselected_entry() {
    let mut bytes = Vec::new();
    for n in 1..=4 {
        permutations(&mut vec![], n, &mut bytes);
    }
    // Concatenation of Python's 64 documents in itertools.permutations(FILES, n) order.
    assert_eq!(
        sha256_hex(&bytes),
        "ba4e3b9fc11a824b3d4862218cb600966764aa4f7ed0cc125177dc409357228c"
    );
    let pin = LocalPin::decode(BEFORE.as_bytes()).unwrap();
    assert_eq!(
        pin.verify(&after_pin(), &["unknown"]),
        Err(PinError::UnknownPath)
    );
    assert_eq!(
        pin.updated(&after_pin(), &[FILES[0], "unknown"]),
        Err(PinError::UnknownPath)
    );
}

#[test]
fn k11_canonical_decoder_requires_complete_coherent_entries() {
    let mut missing: serde_json::Value = serde_json::from_str(BEFORE).unwrap();
    missing["files"].as_object_mut().unwrap().remove(FILES[2]);
    for invalid in [
        String::new(),
        BEFORE[..40].into(),
        format!("{}\n", serde_json::to_string_pretty(&missing).unwrap()),
        BEFORE.trim_end().into(),
        BEFORE.replace("\"schema\": 1", "\"schema\": 2"),
        BEFORE.replace("\"schema\": 1", "\"schema\": 1, \"extra\": 0"),
        BEFORE.replace("variants.toml", "missing.toml"),
        BEFORE.replace("      \"mode\": null,\n", ""),
        BEFORE.replace(",\n      \"sha256\": null", ""),
        BEFORE.replace("false", "true"),
        BEFORE.replace("100644", "120000"),
        BEFORE.replace("100644", "100600"),
        BEFORE.replace("0888bbdd", "0888bbd"),
        BEFORE.replace("0888bbdd", "0888bbdz"),
        BEFORE.replace("0888bbdd", "0888BBDD"),
    ] {
        assert!(LocalPin::decode(invalid.as_bytes()).is_err(), "{invalid}");
    }
}

#[test]
fn k11_snapshot_separates_missing_pin_malformed_drift_and_io() {
    let snapshot = LocalSnapshot::capture(sample_observations()).unwrap();
    let stored = snapshot.pin().encode().unwrap();
    assert_eq!(
        sha256_hex(&stored),
        "9e8637fdf2483328d1c553946133912e76bba80706c888eadc9713730ea9217a"
    );
    assert_eq!(snapshot.present(), [true, true, false, true]);

    let policy = snapshot.verified(StoredPin::Present(&stored)).unwrap();
    assert_eq!(policy.config.mode, "local");
    assert_eq!(policy.config.target.as_deref(), Some("topic/main"));
    assert_eq!(policy.digest, LOCAL_DIGEST);
    assert_eq!(policy.baseline_bytes, BASELINE);

    assert!(matches!(
        snapshot.verified(StoredPin::MissingPin),
        Err(LocalMismatch::MissingPin)
    ));
    assert!(matches!(
        snapshot.verified(StoredPin::Present(b"")),
        Err(LocalMismatch::Malformed(PinError::Json))
    ));
    let io_err = FenceError::new(ErrorKind::IoRefusal, "goodfence-io", "simulated read error");
    assert!(matches!(
        snapshot.verified(StoredPin::Io(io_err)),
        Err(LocalMismatch::Io(err)) if err.kind == ErrorKind::IoRefusal
    ));
}

#[test]
fn k11_all_four_document_drift_cases_detected_even_with_equal_policy_digest() {
    let initial = LocalSnapshot::capture(sample_observations()).unwrap();
    let stored = initial.pin().encode().unwrap();
    let lf = b"schema=1\nmode=\"local\"\ntarget=\"topic/main\"\n";
    for (i, replacement, digest) in [
        (
            0,
            obs(lf, 10, 0o100644),
            "31b01386ed48914f323cf9c5bb17721f97dad5b6d6fb01a54ce540d8d882c592",
        ),
        (1, obs(BASELINE, 11, 0o100644), LOCAL_DIGEST),
        (
            2,
            obs(b"schema=1\n", 12, 0o100644),
            "9c1f46144aaaba7ba841bdd0b831afdfb70fd1d412ac6ec9e532a79f92359bdf",
        ),
        (
            3,
            Observation::VerifiedAbsent,
            "3858bc4805d41205a2f0f7b4f310c9b29088867c7058e36133255ba2cf63621c",
        ),
    ] {
        let mut files = sample_observations();
        files[i] = replacement;
        let current = LocalSnapshot::capture(files).unwrap();
        let Err(LocalMismatch::Drift(findings)) = current.verified(StoredPin::Present(&stored))
        else {
            panic!("expected drift at {}", FILES[i]);
        };
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].file, FILES[i]);
        let fresh = current.pin().encode().unwrap();
        assert_eq!(
            current
                .verified(StoredPin::Present(&fresh))
                .unwrap()
                .digest,
            digest
        );
    }
}

#[test]
fn k11_typed_pin_accepts_reordered_keys_and_whitespace_without_mutating_writer() {
    let snapshot = LocalSnapshot::capture(sample_observations()).unwrap();
    let original = snapshot.pin().encode().unwrap();
    let crlf = String::from_utf8(original.clone())
        .unwrap()
        .replace('\n', "\r\n");
    for bytes in [
        reordered_json(&original),
        crlf.into_bytes(),
        original[..original.len() - 1].to_vec(),
    ] {
        assert_eq!(LocalPin::decode(&bytes), Err(PinError::NonCanonical));
        let policy = snapshot.verified(StoredPin::Present(&bytes)).unwrap();
        assert_eq!(policy.digest, LOCAL_DIGEST);
        assert_eq!(snapshot.pin().encode().unwrap(), original);
    }
}

#[test]
fn k11_typed_pin_checks_all_four_slots_under_noncanonical_formatting() {
    let original = LocalSnapshot::capture(sample_observations()).unwrap();
    let bytes = reordered_json(&original.pin().encode().unwrap());
    let mut files = sample_observations();
    for (i, slot) in files.iter_mut().enumerate() {
        match slot {
            Observation::Present { identity, .. } => {
                identity.mode = if identity.mode == 0o100644 {
                    0o100755
                } else {
                    0o100644
                };
            }
            Observation::VerifiedAbsent => {
                *slot = obs(b"schema=1\n", i as u128, 0o100644);
            }
        }
    }
    let changed = LocalSnapshot::capture(files).unwrap();
    let Err(LocalMismatch::Drift(findings)) = changed.verified(StoredPin::Present(&bytes)) else {
        panic!("expected drift on all four files");
    };
    assert!(findings.iter().map(|f| f.file.as_str()).eq(FILES));
}

#[test]
fn k11_typed_pin_requires_unique_named_keys_and_explicit_nulls() {
    let snapshot = LocalSnapshot::capture(sample_observations()).unwrap();
    let input = String::from_utf8(reordered_json(&snapshot.pin().encode().unwrap())).unwrap();
    let malformed = |bytes: &[u8]| {
        assert!(
            matches!(
                snapshot.verified(StoredPin::Present(bytes)),
                Err(LocalMismatch::Malformed(_))
            ),
            "accepted malformed pin: {}",
            String::from_utf8_lossy(bytes)
        );
    };
    let doc: serde_json::Value = serde_json::from_str(&input).unwrap();
    let files = &doc["files"];
    let absent = &files[FILES[2]];
    for value in [
        serde_json::json!([files, 1]),
        serde_json::json!({"schema": 1, "files": []}),
        serde_json::json!({"schema": 1}),
        serde_json::json!({"files": files}),
    ] {
        malformed(&serde_json::to_vec(&value).unwrap());
    }
    for schema in ["true", "null", "0", "2", "1.0", "\"1\""] {
        malformed(
            input
                .replace("\"schema\":1", &format!("\"schema\":{schema}"))
                .as_bytes(),
        );
    }
    for path in FILES {
        let mut missing = doc.clone();
        missing["files"].as_object_mut().unwrap().remove(path);
        malformed(&serde_json::to_vec(&missing).unwrap());
        for key in ["mode", "present", "sha256"] {
            let mut missing = doc.clone();
            missing["files"][path].as_object_mut().unwrap().remove(key);
            malformed(&serde_json::to_vec(&missing).unwrap());
        }
    }
    let with_extra = format!(r#""extra":{absent},".goodfence/variants.toml""#);
    let duplicate =
        format!(r#""\u002egoodfence/variants.toml":{absent},".goodfence/variants.toml""#);
    for (from, to) in [
        (r#""schema":1"#, r#""schema":1,"more":null"#),
        (r#""schema":1"#, r#""schema":1,"sch\u0065ma":1"#),
        (r#""files":"#, r#""files":{},"files":"#),
        (r#"".goodfence/variants.toml""#, &with_extra),
        (r#"".goodfence/variants.toml""#, &duplicate),
        (r#""mode":null"#, r#""mode":null,"mode":null"#),
        (r#""present":false"#, r#""present":false,"extra":0"#),
    ] {
        assert!(input.contains(from));
        malformed(input.replace(from, to).as_bytes());
    }
    malformed(format!("{input} null").as_bytes());
}

#[test]
fn k11_typed_pin_distinguishes_malformed_entries_from_valid_drift() {
    use serde_json::json;
    let snapshot = LocalSnapshot::capture(sample_observations()).unwrap();
    let mut doc: serde_json::Value =
        serde_json::from_slice(&snapshot.pin().encode().unwrap()).unwrap();
    let hash = "a".repeat(64);
    let entry = |mode, present, sha256| json!({"mode":mode,"present":present,"sha256":sha256});
    for invalid in [
        json!([null, false, null]),
        entry(json!(null), json!(0), json!(null)),
        entry(json!(null), json!(true), json!(null)),
        entry(json!("100644"), json!(true), json!(null)),
        entry(json!("100755"), json!(false), json!(hash)),
        entry(json!(100644), json!(true), json!(hash)),
        entry(json!("100600"), json!(true), json!(hash)),
        entry(json!("100644"), json!(true), json!(hash.to_uppercase())),
        entry(json!("100644"), json!(true), json!(&hash[1..])),
        entry(json!("100644"), json!(true), json!(1)),
        entry(json!("120000"), json!(true), json!(hash)),
        entry(json!("other"), json!(true), json!(hash)),
    ] {
        doc["files"][FILES[2]] = invalid;
        let bytes = serde_json::to_vec(&doc).unwrap();
        assert!(matches!(
            snapshot.verified(StoredPin::Present(&bytes)),
            Err(LocalMismatch::Malformed(_))
        ));
    }
    for mode in ["120000", "other"] {
        doc["files"][FILES[2]] = entry(json!(mode), json!(true), json!(null));
        let bytes = serde_json::to_vec(&doc).unwrap();
        let Err(LocalMismatch::Drift(findings)) = snapshot.verified(StoredPin::Present(&bytes))
        else {
            panic!("expected drift from absence to {mode}");
        };
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].file, FILES[2]);
    }
}

#[test]
fn k11_snapshot_rejects_invalid_local_bundle_and_tracks_descriptor_changes() {
    for (i, replacement) in [
        (0, Observation::VerifiedAbsent),
        (0, obs(b"schema=1\nmode=\"team\"\n", 10, 0o100644)),
        (1, Observation::VerifiedAbsent),
        (
            1,
            obs(b"schema=1\ndetector=\"goodfence/1\"\n", 11, 0o100644),
        ),
        (2, obs(b"bad [", 12, 0o100644)),
        (3, obs(b"\xff", 13, 0o100644)),
        (3, obs(b"", 13, 0o120000)),
    ] {
        let mut files = sample_observations();
        files[i] = replacement;
        assert!(LocalSnapshot::capture(files).is_err(), "{}", FILES[i]);
    }
    let mut short = sample_observations();
    if let Observation::Present { bytes, .. } = &mut short[0] {
        bytes.pop();
    }
    assert!(LocalSnapshot::capture(short).is_err());

    let before = LocalSnapshot::capture(sample_observations()).unwrap();
    let stored = before.pin().encode().unwrap();
    let mut files = sample_observations();
    if let Observation::Present { identity, .. } = &mut files[0] {
        identity.file_id += 1;
    }
    if let Observation::Present { identity, .. } = &mut files[3] {
        identity.mtime_ns += 1;
    }
    let after = LocalSnapshot::capture(files).unwrap();
    assert_eq!(before.changed_identities(&after), [FILES[0], FILES[3]]);
    assert!(after.verified(StoredPin::Present(&stored)).is_ok());
}

#[cfg(unix)]
#[test]
fn k11_posix_private_slot_matches_python_fsencode_for_raw_non_utf8_paths() {
    use goodfence_native::authority::local::private_posix_slot;
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt};
    let slot_name = |bytes| {
        let PinSlotKind::Private { namespace, name } =
            private_posix_slot(Path::new(OsStr::from_bytes(bytes))).unwrap()
        else {
            panic!("expected private slot");
        };
        assert_eq!(namespace, "pins");
        name
    };
    assert_eq!(
        slot_name(b"/synthetic/nonutf_\xff"),
        "762b1190ca1219fa477d6f96b1453ab1ae612c7969dde67d7e54c6fa90e62669.json"
    );
    assert_eq!(
        slot_name(b"/synthetic/nonutf_\xfe"),
        "06c989dd116ba95eed33e19633b07e72cb727d531a38fe644c63fb2a85571edf.json"
    );
    assert_ne!(
        slot_name(b"/synthetic/nonutf_\xff"),
        slot_name("/synthetic/nonutf_\u{fffd}".as_bytes())
    );
    assert!(private_posix_slot(Path::new("relative")).is_err());
}

// --- Real Git primary & linked worktree tests (zero direct Command::new) ---

struct Pair(PathBuf);

impl Drop for Pair {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn git_at(root: &Path, args: &[&str]) {
    let spec = ChildSpec {
        exe: "git".into(),
        args: args.iter().map(|arg| arg.to_string()).collect(),
        cwd: root.to_owned(),
        env_overrides: vec![
            ("GIT_CONFIG_NOSYSTEM".into(), "1".into()),
            (
                "GIT_CONFIG_GLOBAL".into(),
                root.join("no-global").to_str().unwrap().into(),
            ),
        ],
        stdout_limit: 4096,
        stderr_limit: 4096,
    };
    let out = run_child_with_deadline(&spec, Instant::now() + Duration::from_secs(15)).unwrap();
    assert_eq!(
        out.exit_code,
        Some(0),
        "{args:?} {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

impl Pair {
    fn new(with_goodfence: bool) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let seq = NEXT.fetch_add(1, Ordering::Relaxed);
        #[cfg(unix)]
        let base_tmp = std::env::temp_dir().canonicalize().unwrap();
        #[cfg(not(unix))]
        let base_tmp = std::env::temp_dir();
        let path = base_tmp.join(format!("gf-k11-{}-{seq}", std::process::id()));
        fs::create_dir(&path).unwrap();
        let pair = Self(path);
        let main = pair.0.join("main");
        fs::create_dir(&main).unwrap();
        git_at(
            &main,
            &[
                "init",
                "-q",
                "-b",
                "main",
                "--template=",
                "--object-format=sha1",
            ],
        );
        git_at(
            &main,
            &[
                "-c",
                "user.name=fixture",
                "-c",
                "user.email=fixture@example.invalid",
                "commit",
                "--allow-empty",
                "-qm",
                "seed",
            ],
        );
        git_at(
            &main,
            &["worktree", "add", "-q", "--detach", "../linked", "HEAD"],
        );
        if with_goodfence {
            for (root, pin) in pair.worktrees() {
                fs::create_dir(root.join(".goodfence")).unwrap();
                for (name, data) in FILES.into_iter().zip([LOCAL, BASELINE, VARIANTS, b""]) {
                    fs::write(root.join(name), data).unwrap();
                }
                let stored =
                    LocalPin::snapshot([regular(LOCAL), regular(BASELINE), regular(VARIANTS), regular(b"")])
                        .encode()
                        .unwrap();
                assert_eq!(
                    sha256_hex(&stored),
                    "f3ad00fe6c08f6a87ca506e32e60eb602dd46adafc0bed425159ce25ba54174a"
                );
                fs::write(pin, stored).unwrap();
            }
        }
        pair
    }

    fn worktrees(&self) -> [(PathBuf, PathBuf); 2] {
        let main = self.0.join("main");
        let git = main.join(".git");
        [
            (main, git.join(PIN_NAME)),
            (
                self.0.join("linked"),
                git.join("worktrees/linked").join(PIN_NAME),
            ),
        ]
    }
}

fn dir_snapshot(dir: &Path) -> Vec<(Vec<u8>, u64, bool)> {
    let mut rows = Vec::new();
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let meta = entry.metadata().unwrap();
        #[cfg(unix)]
        let name = {
            use std::os::unix::ffi::OsStrExt;
            entry.file_name().as_bytes().to_vec()
        };
        #[cfg(not(unix))]
        let name = entry.file_name().to_string_lossy().into_owned().into_bytes();
        rows.push((name, meta.len(), meta.is_file()));
    }
    rows.sort();
    rows
}

fn replace_identically(path: &Path) {
    let previous = path.with_extension("previous");
    fs::rename(path, &previous).unwrap();
    fs::copy(&previous, path).unwrap();
    fs::remove_file(previous).unwrap();
}

#[test]
fn k11_inspect_path_reports_verified_absent_when_goodfence_dir_missing() {
    let pair = Pair::new(false);
    for (root, _) in pair.worktrees() {
        assert!(matches!(
            Worktree::inspect_path(&root),
            WorktreeInspection::VerifiedAbsent
        ));
        assert!(Worktree::open(&root).is_err());
    }
}

#[test]
fn k11_worktree_inspection_is_read_only_and_detects_mid_check_identity_change() {
    let pair = Pair::new(true);
    let [(primary, _), (linked, _)] = pair.worktrees();
    assert_eq!(
        Worktree::open(&primary)
            .unwrap()
            .change(&Worktree::open(&linked).unwrap()),
        Some(Change::Churn)
    );

    for (root, pin) in pair.worktrees() {
        let gf_dir = root.join(".goodfence");
        let pin_dir = pin.parent().unwrap();
        let before_gf = dir_snapshot(&gf_dir);
        let before_git = dir_snapshot(pin_dir);

        let before = Worktree::open(&root).unwrap();
        assert_eq!(before.present(), [true, true, true, true]);
        assert!(matches!(before.status(), LocalStatus::Verified(_)));
        let before_digest = before.binding_digest().unwrap();

        // Zero writes to .goodfence or Git admin dir.
        assert_eq!(dir_snapshot(&gf_dir), before_gf);
        assert_eq!(dir_snapshot(pin_dir), before_git);

        // Unrelated file writes do not register as policy/pin change.
        fs::write(root.join("notes.txt"), b"unrelated").unwrap();
        let untouched = Worktree::open(&root).unwrap();
        assert_eq!(before.change(&untouched), None);
        assert_eq!(untouched.binding_digest().unwrap(), before_digest);

        // Mid-check identical policy file replacement is caught by IdentityOnly.
        replace_identically(&root.join(FILES[1]));
        let after_policy = Worktree::open(&root).unwrap();
        assert!(after_policy.verified().is_ok());
        assert_eq!(before.change(&after_policy), Some(Change::IdentityOnly));
        assert_ne!(after_policy.binding_digest().unwrap(), before_digest);

        // Mid-check identical pin replacement is caught by IdentityOnly.
        replace_identically(&pin);
        let after_pin_obs = Worktree::open(&root).unwrap();
        assert!(after_pin_obs.verified().is_ok());
        assert_eq!(after_policy.change(&after_pin_obs), Some(Change::IdentityOnly));

        // Compact pin verifies cleanly while registering Churn vs pretty bytes.
        let doc: serde_json::Value = serde_json::from_slice(&fs::read(&pin).unwrap()).unwrap();
        let compact = serde_json::to_vec(&doc).unwrap();
        assert_eq!(
            sha256_hex(&compact),
            "02aeaf989dc6176f4fe2e6e78cf1b4c21051eff4717e931faf8c0a45582683c2"
        );
        fs::write(&pin, &compact).unwrap();
        let after_compact = Worktree::open(&root).unwrap();
        assert!(after_compact.verified().is_ok());
        assert_eq!(after_pin_obs.change(&after_compact), Some(Change::Churn));
        assert_eq!(fs::read(&pin).unwrap(), compact);
    }
}

#[test]
fn k11_absent_optional_document_matches_only_recorded_absence() {
    let pair = Pair::new(true);
    for (root, pin) in pair.worktrees() {
        let before = Worktree::open(&root).unwrap();
        fs::remove_file(root.join(FILES[2])).unwrap();
        let missing = Worktree::open(&root).unwrap();
        assert_eq!(missing.present(), [true, true, false, true]);
        assert_eq!(before.change(&missing), Some(Change::Churn));
        let Err(LocalMismatch::Drift(findings)) = missing.verified() else {
            panic!("expected drift on removed variants");
        };
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].file, FILES[2]);

        let stored = LocalPin::snapshot([
            regular(LOCAL),
            regular(BASELINE),
            FileState::VerifiedAbsent,
            regular(b""),
        ])
        .encode()
        .unwrap();
        assert_eq!(
            sha256_hex(&stored),
            "c3df52c49525f2c78d50d3b6e49e2a1d232e078e7ec0244b4e653f1b30ae75c7"
        );
        fs::write(pin, stored).unwrap();
        assert!(Worktree::open(&root).unwrap().verified().is_ok());
        assert!(!root.join(FILES[2]).exists());
    }
}

#[test]
fn k11_linked_pin_never_inherits_primary_and_io_refusal_never_collapses() {
    let pair = Pair::new(true);
    let [(main, common), (linked, pin)] = pair.worktrees();
    let main_obs = Worktree::open(&main).unwrap();
    assert_eq!(fs::read(&common).unwrap(), fs::read(&pin).unwrap());

    // Missing linked pin -> MissingPin (never falls back to matching primary pin).
    fs::remove_file(&pin).unwrap();
    assert!(matches!(
        Worktree::open(&linked).unwrap().status(),
        LocalStatus::MissingPin
    ));
    assert!(!pin.exists());

    // Malformed linked pin -> Malformed.
    fs::write(&pin, b"{}").unwrap();
    assert!(matches!(
        Worktree::open(&linked).unwrap().status(),
        LocalStatus::Malformed(PinError::Json)
    ));
    assert_eq!(fs::read(&pin).unwrap(), b"{}");

    // Oversize linked pin -> IoRefusal (never MissingPin or VerifiedAbsent).
    fs::File::create(&pin)
        .unwrap()
        .set_len(1024 * 1024 + 1)
        .unwrap();
    assert!(matches!(
        Worktree::inspect_path(&linked),
        WorktreeInspection::Io(err) if err.kind == ErrorKind::IoRefusal
    ));
    assert!(matches!(
        Worktree::open(&linked),
        Err(err) if err.kind == ErrorKind::IoRefusal
    ));
    // Primary remains untouched.
    assert_eq!(main_obs.change(&Worktree::open(&main).unwrap()), None);

    // Oversize optional document -> IoRefusal (never VerifiedAbsent).
    let variants = main.join(FILES[2]);
    fs::File::create(&variants)
        .unwrap()
        .set_len(16 * 1024 * 1024 + 1)
        .unwrap();
    assert!(matches!(
        Worktree::open(&main),
        Err(err) if err.kind == ErrorKind::IoRefusal
    ));
}

#[cfg(unix)]
#[test]
fn k11_marker_mismatch_and_symlink_and_mode_drift_fail_closed() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let pair = Pair::new(true);
    let [(root, _), (linked, _)] = pair.worktrees();

    // Marker target mismatch is rejected before opening pin.
    assert!(Worktree::open_with_marker(&root, Some("topic/main")).is_ok());
    assert!(Worktree::open_with_marker(&root, Some("other/branch")).is_err());

    // Mode-only chmod triggers Drift even with unchanged bytes.
    let cfg = root.join(FILES[0]);
    let before = Worktree::open(&root).unwrap();
    fs::set_permissions(&cfg, fs::Permissions::from_mode(0o601)).unwrap();
    let after = Worktree::open(&root).unwrap();
    assert_eq!(before.change(&after), Some(Change::Churn));
    assert!(matches!(after.status(), LocalStatus::Drift(f) if f.len() == 1 && f[0].file == FILES[0]));
    assert_eq!(fs::read(&cfg).unwrap(), LOCAL);

    // Symlink optional document is rejected with Io, never treated as VerifiedAbsent.
    let variants = linked.join(FILES[2]);
    fs::remove_file(&variants).unwrap();
    let target = linked.join("real-variants.toml");
    fs::write(&target, VARIANTS).unwrap();
    symlink(&target, &variants).unwrap();
    assert!(matches!(
        Worktree::inspect_path(&linked),
        WorktreeInspection::Io(_)
    ));
}

#[cfg(windows)]
#[test]
fn k11_worktrees_open_via_windows_short_and_verbatim_paths() {
    let pair = Pair::new(true);
    let [(primary, _), (linked, _)] = pair.worktrees();
    let baseline_main = Worktree::open(&primary).unwrap();
    let baseline_linked = Worktree::open(&linked).unwrap();
    assert!(baseline_main.verified().is_ok());
    assert!(baseline_linked.verified().is_ok());

    // Verbatim extended-length (\\?\C:\...) paths from fs::canonicalize must bind cleanly.
    let verbatim_main = fs::canonicalize(&primary).unwrap();
    let verbatim_linked = fs::canonicalize(&linked).unwrap();
    assert!(verbatim_main.to_string_lossy().starts_with(r"\\?\"));
    let v_main = Worktree::open(&verbatim_main).unwrap();
    let v_linked = Worktree::open(&verbatim_linked).unwrap();
    assert!(v_main.verified().is_ok());
    assert!(v_linked.verified().is_ok());
    assert_eq!(baseline_main.change(&v_main), None);
    assert_eq!(baseline_linked.change(&v_linked), None);

    // Lowercase drive-letter alias must bind cleanly.
    let lower_str = primary.to_string_lossy();
    if let Some((first, rest)) = lower_str.split_at_checked(1) {
        let lower_main = PathBuf::from(format!("{}{rest}", first.to_ascii_lowercase()));
        let l_main = Worktree::open(&lower_main).unwrap();
        assert!(l_main.verified().is_ok());
        assert_eq!(baseline_main.change(&l_main), None);
    }

    // NTFS 8.3 short-path alias (e.g. C:\Users\RUNNER~1\... or GF-K11~1) must bind cleanly.
    let spec = ChildSpec {
        exe: "cmd".into(),
        args: vec!["/C".into(), "for %I in (.) do @echo %~sI".into()],
        cwd: pair.0.clone(),
        env_overrides: vec![],
        stdout_limit: 4096,
        stderr_limit: 4096,
    };
    let out = run_child_with_deadline(&spec, Instant::now() + Duration::from_secs(15)).unwrap();
    assert_eq!(out.exit_code, Some(0));
    let short_root = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
    assert!(
        short_root.is_dir(),
        "expected existing short root dir, got {:?}",
        short_root
    );
    let short_main = short_root.join("main");
    let short_linked = short_root.join("linked");
    if short_root != pair.0 {
        assert!(
            short_root.to_string_lossy().contains('~'),
            "expected 8.3 short path, got {}",
            short_root.display()
        );
        let s_main = Worktree::open(&short_main).unwrap();
        let s_linked = Worktree::open(&short_linked).unwrap();
        assert!(s_main.verified().is_ok());
        assert!(s_linked.verified().is_ok());
        assert_eq!(baseline_main.change(&s_main), None);
        assert_eq!(baseline_linked.change(&s_linked), None);
    }

    // The entry of the linked checkout now names another folder. The checkout itself must still belong to its entry. The
    // main one opens: Git reads the entry of a neighbour only to list or prune it, so `git status` answers there as before.
    let decoy = pair.0.join("decoy");
    fs::create_dir(&decoy).unwrap();
    fs::write(
        primary.join(".git/worktrees/linked/gitdir"),
        format!("{}/.git\n", decoy.to_string_lossy().replace('\\', "/")),
    )
    .unwrap();
    git_at(&primary, &["status", "--porcelain"]);
    assert!(Worktree::open(&short_main).is_ok());
    assert!(Worktree::open(&short_linked).is_err());
}
