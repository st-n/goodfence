//! End to end through the `settle_batch` binary: inbox files, manifest, key ring, two state copies, board.
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use crate::common::*;
use scoreboard_settle::settle::Object;
use serde_json::{Value, json};

pub(crate) struct Dirs {
    pub(crate) root: PathBuf,
}

impl Dirs {
    pub(crate) fn new() -> Self {
        let root = std::env::temp_dir().join(format!("gf-settle-cli-{}-{}", std::process::id(), unique()));
        for d in ["inbox", "state"] {
            fs::create_dir_all(root.join(d)).unwrap();
        }
        fs::write(root.join("policy.json"), json!({"workflow_shas": [WORKFLOW_SHA]}).to_string()).unwrap();
        fs::write(root.join("secret.bin"), SECRET).unwrap();
        Self { root }
    }

    pub(crate) fn put(&self, objects: &[Object]) {
        let mut manifest = serde_json::Map::new();
        for o in objects {
            let path = self.root.join("inbox").join(&o.name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, &o.data).unwrap();
            if let Some(c) = o.created {
                manifest.insert(o.name.clone(), json!(c));
            }
        }
        fs::write(self.root.join("manifest.json"), json!({"objects": manifest}).to_string()).unwrap();
    }

    pub(crate) fn run(&self, now: i64, extra: &[&str]) -> Output {
        // The real job fetches GitHub's keys on every run, so each run starts with a fresh fetch.
        let jwks = serde_json::from_str::<Value>(&World::new().signer.jwks()).unwrap();
        fs::write(self.root.join("keyring.json"), json!({"fetches": [{"fetched_at": now, "jwks": jwks}]}).to_string()).unwrap();
        let p = |n: &str| self.root.join(n).to_string_lossy().into_owned();
        Command::new(env!("CARGO_BIN_EXE_settle_batch"))
            .args(["--inbox", &p("inbox"), "--manifest", &p("manifest.json"), "--state-dir", &p("state"), "--keyring", &p("keyring.json")])
            .args(["--policy", &p("policy.json"), "--secret-file", &p("secret.bin"), "--export", &p("board.json"), "--now", &now.to_string()])
            .args(extra)
            .output()
            .unwrap()
    }

    fn files(&self) -> Vec<String> {
        fn walk(dir: &Path, base: &Path, out: &mut Vec<String>) {
            for e in fs::read_dir(dir).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() { walk(&p, base, out) } else { out.push(p.strip_prefix(base).unwrap().to_string_lossy().into_owned()) }
            }
        }
        let mut out = Vec::new();
        walk(&self.root.join("inbox"), &self.root.join("inbox"), &mut out);
        out.sort();
        out
    }
}

impl Drop for Dirs {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

pub(crate) fn summary(out: &Output) -> Value {
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    serde_json::from_slice(&out.stdout).unwrap()
}

#[test]
fn a_run_scores_writes_both_copies_publishes_the_board_and_empties_the_inbox() {
    let d = Dirs::new();
    let w = World::new();
    let spec = Spec::new(1, 5, T0 + 100);
    let big = vec![b'x'; 20_000];
    let unlisted = raw_object("submit/7/7/7.json", b"{}\ntoken".to_vec(), T0);
    d.put(&[good(&w, &spec), raw_object("submit/9/9/9.json", big, T0), Object { created: None, ..unlisted }]);
    let out = summary(&d.run(T0 + 200, &[]));
    assert_eq!(out["scored"], 1);
    assert_eq!(out["discarded"], json!({"no-timestamp": 1, "oversize": 1}));
    assert!(d.files().is_empty(), "processed and rejected objects are deleted: {:?}", d.files());
    let current: Value = serde_json::from_slice(&fs::read(d.root.join("state/current.json")).unwrap()).unwrap();
    assert_eq!(current["version"], 1);
    assert!(d.root.join("state/previous.json").exists());
    let board: Value = serde_json::from_slice(&fs::read(d.root.join("board.json")).unwrap()).unwrap();
    assert_eq!(board["entries"].as_array().unwrap().len(), 1);
    assert_eq!(board["entries"][0]["band"], "enrolled");
}

#[test]
fn dry_run_changes_nothing() {
    let d = Dirs::new();
    let w = World::new();
    d.put(&[good(&w, &Spec::new(1, 5, T0 + 100))]);
    let out = summary(&d.run(T0 + 200, &["--dry-run"]));
    assert_eq!(out["scored"], 1);
    assert_eq!(d.files().len(), 1);
    assert!(!d.root.join("state/current.json").exists() && !d.root.join("board.json").exists());
}

#[test]
fn deferred_objects_stay_in_the_inbox_for_the_next_run() {
    let d = Dirs::new();
    let objects: Vec<Object> = (0..2005).map(|i| raw_object(&format!("submit/1/{i}/0.json"), b"junk\n".to_vec(), T0)).collect();
    d.put(&objects);
    let out = summary(&d.run(T0 + 200, &[]));
    assert_eq!(out["deferred"], 5);
    assert_eq!(d.files().len(), 5);
}

#[test]
fn delete_then_seven_days_later_the_row_is_gone_from_both_files() {
    let d = Dirs::new();
    let w = World::new();
    let enroll = Spec::new(4_242_424_242, 9_191_919, T0 + 100);
    d.put(&[good(&w, &enroll)]);
    summary(&d.run(T0 + 200, &[]));
    let del = Spec::new(4_242_424_242, 9_191_919, T0 + DAY).delete();
    d.put(&[good(&w, &del)]);
    summary(&d.run(del.created + 1, &[]));
    let hidden: Value = serde_json::from_slice(&fs::read(d.root.join("state/current.json")).unwrap()).unwrap();
    assert_eq!(hidden["repos"].as_object().unwrap().len(), 1, "hidden but retained");
    let board: Value = serde_json::from_slice(&fs::read(d.root.join("board.json")).unwrap()).unwrap();
    assert!(board["entries"].as_array().unwrap().is_empty());
    d.put(&[]);
    let purge = summary(&d.run(del.created + 7 * DAY + 1, &[]));
    assert_eq!(purge["purged"], 1);
    for name in ["current.json", "previous.json"] {
        let text = fs::read_to_string(d.root.join("state").join(name)).unwrap();
        let doc: Value = serde_json::from_str(&text).unwrap();
        assert!(doc["repos"].as_object().unwrap().is_empty(), "{name}");
    }
}

#[test]
fn bad_arguments_and_weak_secrets_exit_two() {
    let d = Dirs::new();
    d.put(&[]);
    assert_eq!(Command::new(env!("CARGO_BIN_EXE_settle_batch")).output().unwrap().status.code(), Some(2));
    assert_eq!(d.run(T0, &["--bogus", "x"]).status.code(), Some(2));
    fs::write(d.root.join("secret.bin"), b"short").unwrap();
    let out = d.run(T0, &[]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("32 bytes"));
    fs::write(d.root.join("secret.bin"), SECRET).unwrap();
    fs::write(d.root.join("policy.json"), json!({"workflow_shas": ["main"]}).to_string()).unwrap();
    assert_eq!(d.run(T0, &[]).status.code(), Some(2), "a branch name is not a pinned commit");
}

#[cfg(unix)]
#[test]
fn symlinks_in_the_inbox_are_never_followed() {
    let d = Dirs::new();
    let outside = d.root.join("outside.txt");
    fs::write(&outside, b"do not read or delete me").unwrap();
    std::os::unix::fs::symlink(&outside, d.root.join("inbox/link.json")).unwrap();
    d.put(&[]);
    let out = summary(&d.run(T0, &[]));
    assert_eq!(out["scored"], 0);
    assert!(outside.exists(), "a link must never lead the job out of the inbox");
}

/// What `scoreboard.yml` does with `goodfence check --ci --format json` (P4.2): the integer totals it reports
/// today plus the policy digest as the scope. Fixtures are real native-engine output (see `tests/fixtures`).
fn receipt_from_check(check_json: &str, spec: &Spec) -> Vec<u8> {
    let result: Value = serde_json::from_str(check_json).unwrap();
    let total = |key: &str| match &result[key] {
        Value::Array(items) => items.len() as u64,
        other => other.as_u64().unwrap_or_else(|| panic!("{key} is not an integer count: {other}")),
    };
    let mut receipt = spec.receipt();
    receipt.counts = ["hard_fail", "warn", "waived"].iter().map(|k| (k.to_string(), u32::try_from(total(k)).unwrap())).collect();
    receipt.scope_digest = result["policy_digest"].as_str().expect("policy_digest").to_string();
    serde_json::to_vec(&receipt).unwrap()
}

#[test]
fn a_real_check_ci_json_becomes_a_receipt_that_settle_batch_accepts() {
    for (fixture, text, debt) in [
        ("clean", include_str!("../fixtures/check_ci_clean.json"), 0),
        ("finding", include_str!("../fixtures/check_ci_finding.json"), 1),
    ] {
        let (d, w) = (Dirs::new(), World::new());
        let spec = Spec::new(1, 5, T0 + 100);
        let bytes = receipt_from_check(text, &spec);
        let parsed = scoreboard_settle::receipt::parse(&bytes).unwrap_or_else(|e| panic!("{fixture}: {e:?}"));
        assert_eq!((parsed.debt(), parsed.repository_id.as_str()), (debt, "1"), "{fixture}");
        d.put(&[Build::new(&spec).receipt_bytes(bytes).finish(&w)]);
        let out = summary(&d.run(T0 + 200, &[]));
        assert_eq!((out["scored"].clone(), out["discarded"].clone()), (json!(1), json!({})), "{fixture}: {out}");
        let board: Value = serde_json::from_slice(&fs::read(d.root.join("board.json")).unwrap()).unwrap();
        assert_eq!(board["entries"][0]["band"], "enrolled", "{fixture}");
        assert!(d.files().is_empty(), "{fixture}");
    }
}

#[test]
fn a_private_repository_asking_for_owner_is_counted_as_downgraded_and_still_scored() {
    let (d, w) = (Dirs::new(), World::new());
    let spec = Spec::new(1, 5, T0 + 100).link(scoreboard_settle::receipt::Link::Owner);
    d.put(&[Build::new(&spec).claims(|c| drop(c.insert("repository_visibility".into(), json!("private")))).finish(&w)]);
    let out = summary(&d.run(T0 + 200, &[]));
    assert_eq!((out["scored"].clone(), out["downgraded_to_anonymous"].clone()), (json!(1), json!(1)), "{out}");
    let board = fs::read_to_string(d.root.join("board.json")).unwrap();
    assert!(!board.contains("owner-5") && board.contains("anon-"), "{board}");
}
