//! The receipts that `.github/workflows/scoreboard.yml` and `scoreboard-delete.yml` really emit are settled by
//! the real `settle_batch` binary.
//!
//! Each step body is cut out of the workflow file and run with bash the way the runner runs it. The receipt it
//! writes is signed into an inbox object with the harness key, so a change to either side that stops them agreeing
//! (for example a missing `repository_id`) fails here instead of in production, where the object would be discarded.
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use crate::cli::{Dirs, summary};
use crate::common::*;
use scoreboard_settle::receipt::Action;
use serde_json::{Value, json};

const REPO: u64 = 4_242_424_242;
const OTHER_REPO: u64 = 7_000_000_001;
const OWNER: u64 = 9_191_919;

fn scratch(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("gf-settle-wf-{label}-{}-{}", std::process::id(), unique()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// The `run: |` body of the first step of `job` whose name starts with `step`, dedented.
fn step_body(file: &str, job: &str, step: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.github/workflows").join(file);
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let lines: Vec<&str> = text.lines().collect();
    let first = lines.iter().position(|l| *l == format!("  {job}:")).unwrap_or_else(|| panic!("{file}: no job {job}"));
    let is_job = |l: &&str| l.starts_with("  ") && !l.starts_with("   ");
    let last = lines[first + 1..].iter().position(is_job).map_or(lines.len(), |i| first + 1 + i);
    let name = format!("      - name: {step}");
    let at = lines[first..last].iter().position(|l| l.starts_with(&name)).unwrap_or_else(|| panic!("{file}: no step {step}")) + first;
    let run = lines[at..last].iter().position(|l| *l == "        run: |").unwrap_or_else(|| panic!("{file}: step {step} has no run")) + at;
    assert!(lines[at + 1..run].iter().all(|l| !l.starts_with("      - ")), "{file}: step {step} has no run body");
    let body: Vec<&str> = lines[run + 1..last].iter().copied().take_while(|l| l.trim().is_empty() || l.starts_with("          ")).collect();
    body.iter().map(|l| l.get(10..).unwrap_or("")).collect::<Vec<_>>().join("\n") + "\n"
}

const GH_SHIM: &str = r#"#!/usr/bin/env bash
# `gh api repos/X --jq .visibility` and `gh api repos/X/contents/.goodfence/scoreboard.toml?ref=SHA`.
case "$*" in
  *--jq*.visibility*) [[ -n "${FAKE_VISIBILITY:-}" ]] || exit 1; echo "$FAKE_VISIBILITY";;
  *contents/.goodfence/scoreboard.toml*) [[ -n "${FAKE_TOML:-}" ]] || exit 1
    python3 -I -S -c 'import base64, json, sys; d = open(sys.argv[1], "rb").read(); print(json.dumps({"type": "file", "encoding": "base64", "size": len(d), "content": base64.b64encode(d).decode()}))' "$FAKE_TOML";;
  *) exit 1;;
esac
"#;

/// One runner job: a scratch directory that holds the shims, the checkout and the step outputs.
struct Job {
    dir: PathBuf,
}

impl Job {
    fn new(label: &str) -> Self {
        let dir = scratch(label);
        fs::create_dir_all(dir.join("bin")).unwrap();
        fs::write(dir.join("bin/gh"), GH_SHIM).unwrap();
        Command::new("chmod").args(["+x"]).arg(dir.join("bin/gh")).status().unwrap();
        fs::create_dir_all(dir.join("work")).unwrap();
        Self { dir }
    }

    fn work(&self) -> PathBuf {
        self.dir.join("work")
    }

    fn git(&self, args: &[&str]) -> String {
        let out = Command::new("git")
            .args(args)
            .current_dir(self.work())
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("HOME", &self.dir)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@example.invalid")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@example.invalid")
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    }

    /// A repository whose second commit adds the consent file. Returns (commit, parent).
    fn commit_consent(&self, toml: &str) -> (String, String) {
        self.git(&["init", "-q", "-b", "main"]);
        fs::write(self.work().join("a.py"), "x = 1\n").unwrap();
        self.git(&["add", "-A"]);
        self.git(&["commit", "-qm", "base"]);
        fs::create_dir_all(self.work().join(".goodfence")).unwrap();
        fs::write(self.work().join(".goodfence/scoreboard.toml"), toml).unwrap();
        self.git(&["add", "-A"]);
        self.git(&["commit", "-qm", "consent"]);
        (self.git(&["rev-parse", "HEAD"]), self.git(&["rev-parse", "HEAD^"]))
    }

    /// Runs a step body with bash as the runner does. Returns the process output and the parsed `$GITHUB_OUTPUT`.
    fn step(&self, body: &str, env: &[(&str, &str)]) -> (Output, BTreeMap<String, String>) {
        let id = unique();
        let script = self.dir.join(format!("step-{id}.sh"));
        let outputs = self.dir.join(format!("out-{id}"));
        fs::write(&script, body).unwrap();
        fs::write(&outputs, "").unwrap();
        let path = format!("{}:{}", self.dir.join("bin").display(), std::env::var("PATH").unwrap());
        let out = Command::new("bash")
            .args(["--noprofile", "--norc", "-eo", "pipefail"])
            .arg(&script)
            .current_dir(self.work())
            .env_clear()
            .env("PATH", path)
            .env("HOME", &self.dir)
            .env("LC_ALL", "C.UTF-8")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GITHUB_OUTPUT", &outputs)
            .env("RUNNER_TEMP", &self.dir)
            .envs(env.iter().copied())
            .output()
            .unwrap();
        assert!(out.status.success(), "step failed: {}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        let parsed = fs::read_to_string(&outputs).unwrap().lines().filter_map(|l| l.split_once('=')).map(|(k, v)| (k.into(), v.into())).collect();
        (out, parsed)
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

struct Emitted {
    receipt: Vec<u8>,
    sha: String,
}

/// `scoreboard.yml`: consent step, receipt step (measure job), re-validation step (submit job).
fn emit_submit(consent: &str, visibility: &str, check_fixture: &str, repo: u64) -> Emitted {
    let job = Job::new("submit");
    let (sha, parent) = job.commit_consent(consent);
    let (repo_id, shared) = (repo.to_string(), "scoreboard.yml");
    let (_, consent_out) = job.step(
        &step_body(shared, "measure", "Read .goodfence/scoreboard.toml"),
        &[("SHA", &sha), ("REPOSITORY", "owner/repo"), ("REPOSITORY_ID", &repo_id), ("GH_TOKEN", "x"), ("FAKE_VISIBILITY", visibility)],
    );
    assert_eq!(consent_out.get("ok").map(String::as_str), Some("true"), "consent step: {consent_out:?}");
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(check_fixture);
    fs::copy(fixture, job.dir.join("check.json")).unwrap();
    let digest = "d".repeat(64);
    let (link, consent_id) = (consent_out["link"].clone(), consent_out["repository_id"].clone());
    let (_, receipt_out) = job.step(
        &step_body(shared, "measure", "Build the closed-schema"),
        &[("SHA", &sha), ("TARGET_SHA", &parent), ("LINK", &link), ("CONSENT_REPOSITORY_ID", &consent_id), ("REPOSITORY_ID", &repo_id),
          ("TOOL_DIGEST", &digest), ("GOODFENCE_VERSION", "0.14.0")],
    );
    let receipt = fs::read(job.work().join("receipt/receipt.json")).unwrap();
    let (_, valid) = job.step(
        &step_body(shared, "submit", "Re-validate the receipt"),
        &[("SHA", &sha), ("REPOSITORY_ID", &repo_id), ("MEASURE_LINK", &link), ("MEASURE_RECEIPT_SHA256", &receipt_out["receipt_sha256"])],
    );
    assert_eq!(valid.get("ok").map(String::as_str), Some("true"), "submit validator rejected the builder's receipt");
    Emitted { receipt, sha }
}

/// `scoreboard-delete.yml`: receipt step (intent job), re-validation step (delete job).
fn emit_delete(consent: Option<&str>, repo: u64) -> Emitted {
    let job = Job::new("delete");
    let (sha, _) = job.commit_consent(consent.unwrap_or("submit = false\n"));
    let repo_id = repo.to_string();
    let toml = job.dir.join("remote.toml");
    fs::write(&toml, consent.unwrap_or("")).unwrap();
    let mut env = vec![("EVENT_NAME", "workflow_dispatch"), ("REF", "refs/heads/main"), ("DEFAULT_BRANCH", "main"), ("REPOSITORY", "owner/repo"),
                       ("REPOSITORY_ID", repo_id.as_str()), ("SHA", sha.as_str()), ("GH_TOKEN", "x")];
    let toml_path = toml.to_string_lossy().into_owned();
    if consent.is_some() {
        env.push(("FAKE_TOML", toml_path.as_str()));
    }
    let (_, built) = job.step(&step_body("scoreboard-delete.yml", "intent", "Build the closed-schema"), &env);
    let receipt = fs::read(job.work().join("receipt/receipt.json")).unwrap();
    let (_, valid) = job.step(
        &step_body("scoreboard-delete.yml", "submit-delete", "Re-validate the delete receipt"),
        &[("SHA", &sha), ("REPOSITORY_ID", &repo_id), ("INTENT_RECEIPT_SHA256", &built["receipt_sha256"])],
    );
    assert_eq!(valid.get("ok").map(String::as_str), Some("true"), "delete validator rejected the builder's receipt");
    Emitted { receipt, sha }
}

fn consent(link: &str, repo: u64, extra: &str) -> String {
    format!("submit = true\nlink = \"{link}\"\nrepository_id = \"{repo}\"\n{extra}")
}

/// Signs the emitted receipt as the token GitHub would issue for that run, puts it in the inbox and settles once.
fn settle(d: &Dirs, w: &World, emitted: &Emitted, spec: Spec, edit_claims: impl Fn(&mut serde_json::Map<String, Value>)) -> Value {
    let spec = Spec { sha: emitted.sha.clone(), ..spec };
    let object = Build::new(&spec).receipt_bytes(emitted.receipt.clone()).claims(edit_claims).finish(w);
    d.put(&[object]);
    summary(&d.run(spec.created + 1, &[]))
}

fn board(d: &Dirs) -> Vec<Value> {
    let doc: Value = serde_json::from_slice(&fs::read(d.root.join("board.json")).unwrap()).unwrap();
    doc["entries"].as_array().unwrap().clone()
}

fn no_edit(_: &mut serde_json::Map<String, Value>) {}

#[test]
fn a_submit_receipt_for_a_clean_check_is_scored_and_the_row_is_pseudonymous() {
    let (d, w) = (Dirs::new(), World::new());
    let emitted = emit_submit(&consent("none", REPO, ""), "public", "check_ci_clean.json", REPO);
    let out = settle(&d, &w, &emitted, Spec::new(REPO, OWNER, T0 + 100), no_edit);
    assert_eq!((out["scored"].clone(), out["discarded"].clone(), out["rows"].clone()), (json!(1), json!({}), json!(1)), "{out}");
    let rows = board(&d);
    assert_eq!(rows.len(), 1);
    assert!(rows[0].get("owner").is_none(), "link = none must not name the owner: {rows:?}");
}

#[test]
fn a_submit_receipt_that_carries_findings_is_scored() {
    let (d, w) = (Dirs::new(), World::new());
    let emitted = emit_submit(&consent("none", REPO, ""), "public", "check_ci_finding.json", REPO);
    let receipt: Value = serde_json::from_slice(&emitted.receipt).unwrap();
    assert_eq!(receipt["counts"], json!({"hard_fail": 1, "warn": 0, "waived": 0}));
    assert_eq!(receipt["repository_id"], json!(REPO.to_string()));
    let out = settle(&d, &w, &emitted, Spec::new(REPO, OWNER, T0 + 100), no_edit);
    assert_eq!((out["scored"].clone(), out["discarded"].clone()), (json!(1), json!({})), "{out}");
}

#[test]
fn link_owner_on_a_public_repository_names_the_owner() {
    let (d, w) = (Dirs::new(), World::new());
    let emitted = emit_submit(&consent("owner", REPO, ""), "public", "check_ci_clean.json", REPO);
    let out = settle(&d, &w, &emitted, Spec::new(REPO, OWNER, T0 + 100), no_edit);
    assert_eq!((out["scored"].clone(), out["downgraded_to_anonymous"].clone(), out["discarded"].clone()), (json!(1), json!(0), json!({})), "{out}");
    assert_eq!(board(&d)[0]["owner"], json!(format!("owner-{OWNER}")));
}

#[test]
fn link_owner_downgraded_by_the_measure_job_is_a_none_receipt_and_stays_anonymous() {
    let (d, w) = (Dirs::new(), World::new());
    let emitted = emit_submit(&consent("owner", REPO, ""), "private", "check_ci_clean.json", REPO);
    assert_eq!(serde_json::from_slice::<Value>(&emitted.receipt).unwrap()["link"], json!("none"));
    let out = settle(&d, &w, &emitted, Spec::new(REPO, OWNER, T0 + 100), |c| {
        c.insert("repository_visibility".into(), json!("private"));
    });
    assert_eq!((out["scored"].clone(), out["downgraded_to_anonymous"].clone(), out["discarded"].clone()), (json!(1), json!(0), json!({})), "{out}");
    assert!(board(&d)[0].get("owner").is_none());
}

#[test]
fn link_owner_whose_token_does_not_say_public_is_settled_as_anonymous_not_dropped() {
    // The measure job saw "public"; the signed token says otherwise. The workflow sends the receipt as it is and
    // settlement downgrades the row (FABLE_CONSENT_LOCKED s2: non-public values publish as anon-<hmac>).
    for visibility in [json!("private"), json!("internal"), json!(null), json!(true)] {
        let (d, w) = (Dirs::new(), World::new());
        let emitted = emit_submit(&consent("owner", REPO, ""), "public", "check_ci_clean.json", REPO);
        assert_eq!(serde_json::from_slice::<Value>(&emitted.receipt).unwrap()["link"], json!("owner"));
        let out = settle(&d, &w, &emitted, Spec::new(REPO, OWNER, T0 + 100), |c| {
            c.insert("repository_visibility".into(), visibility.clone());
        });
        assert_eq!((out["scored"].clone(), out["downgraded_to_anonymous"].clone(), out["discarded"].clone()), (json!(1), json!(1), json!({})), "{visibility}: {out}");
        assert!(board(&d)[0].get("owner").is_none(), "{visibility}");
    }
}

#[test]
fn a_delete_receipt_is_recorded_and_hides_the_row() {
    let (d, w) = (Dirs::new(), World::new());
    let enrol = emit_submit(&consent("none", REPO, ""), "public", "check_ci_clean.json", REPO);
    settle(&d, &w, &enrol, Spec::new(REPO, OWNER, T0 + 100), no_edit);
    assert_eq!(board(&d).len(), 1);
    let gone = emit_delete(None, REPO);
    let receipt: Value = serde_json::from_slice(&gone.receipt).unwrap();
    assert_eq!((receipt["action"].clone(), receipt["repository_id"].clone()), (json!("delete"), json!(REPO.to_string())));
    let spec = Spec { action: Action::Delete, ..Spec::new(REPO, OWNER, T0 + DAY) };
    let out = settle(&d, &w, &gone, spec, no_edit);
    assert_eq!((out["recorded"].clone(), out["discarded"].clone()), (json!(1), json!({})), "{out}");
    assert!(board(&d).is_empty(), "the row is hidden at once");
}

#[test]
fn a_delete_receipt_naming_a_lost_repository_of_the_same_owner_hides_that_row() {
    let (d, w) = (Dirs::new(), World::new());
    let enrol = emit_submit(&consent("none", OTHER_REPO, ""), "public", "check_ci_clean.json", OTHER_REPO);
    settle(&d, &w, &enrol, Spec::new(OTHER_REPO, OWNER, T0 + 100), no_edit);
    assert_eq!(board(&d).len(), 1);
    let named = format!("delete_repository_id = \"{OTHER_REPO}\"\n");
    let gone = emit_delete(Some(&consent("none", REPO, &named)), REPO);
    assert_eq!(serde_json::from_slice::<Value>(&gone.receipt).unwrap()["delete_repository_id"], json!(OTHER_REPO.to_string()));
    let spec = Spec { action: Action::Delete, ..Spec::new(REPO, OWNER, T0 + DAY) };
    let out = settle(&d, &w, &gone, spec, no_edit);
    assert_eq!((out["recorded"].clone(), out["discarded"].clone()), (json!(1), json!({})), "{out}");
    assert!(board(&d).is_empty(), "the lost repository's row is hidden");
}

fn without_repository_id(receipt: &[u8]) -> Vec<u8> {
    let mut doc: Value = serde_json::from_slice(receipt).unwrap();
    doc.as_object_mut().unwrap().remove("repository_id").expect("the workflow receipt carries repository_id");
    serde_json::to_vec(&doc).unwrap()
}

#[test]
fn control_a_receipt_without_repository_id_is_discarded_and_a_foreign_one_is_refused() {
    // The shape the workflows emitted before repository_id was added: settlement must not accept it.
    let (d, w) = (Dirs::new(), World::new());
    let emitted = emit_submit(&consent("none", REPO, ""), "public", "check_ci_clean.json", REPO);
    let old = Emitted { receipt: without_repository_id(&emitted.receipt), sha: emitted.sha.clone() };
    let out = settle(&d, &w, &old, Spec::new(REPO, OWNER, T0 + 100), no_edit);
    assert_eq!((out["scored"].clone(), out["discarded"].clone()), (json!(0), json!({"bad-receipt": 1})), "{out}");
    // A receipt for another repository than the token's (a consent file inherited by a fork).
    let (d, w) = (Dirs::new(), World::new());
    let out = settle(&d, &w, &emitted, Spec::new(REPO + 1, OWNER, T0 + 100), |c| {
        c.insert("repository_id".into(), json!((REPO + 1).to_string()));
    });
    assert_eq!((out["scored"].clone(), out["discarded"].clone()), (json!(0), json!({"repository-mismatch": 1})), "{out}");
}
