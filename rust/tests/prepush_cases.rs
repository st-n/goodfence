#![allow(clippy::disallowed_methods)] // Drives the real binary and Git.
//! Real Git pushes and direct protocol probes for every case in `tests/ng/P/prepush_cases.json`, across SHA-1 and SHA-256.

use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fmt::Write as _,
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::atomic::{AtomicU32, Ordering},
    time::SystemTime,
};

const GOOD: &str = "def a():\n    return 2\n";
const BAD: &str = "def a():\n    return 2  # noqa: E501\n";
const ALLOW: &str = "[hooks]\nallow_orphan_refs = [\"refs/heads/gh-pages\"]\n";
const URL: &str = "https://bob:hunter2secret@h.invalid/x";
const BASELINE: &str = "schema = 1\ndetector = \"goodfence/2\"\n";

static NEXT: AtomicU32 = AtomicU32::new(0);

#[derive(Deserialize)]
struct Case {
    id: usize,
    name: String,
    rc: i32,
    native: Option<i32>,
    note: Option<String>,
}

fn config(target: &str, extra: &str) -> String {
    format!(
        "schema = 1\nmode = \"team\"\ntarget = \"{target}\"\nlanguages = [\"python\"]\nprotected_globs = [\"ci.yml\"]\n{extra}"
    )
}

fn load_cases() -> Vec<Case> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../tests/ng/P/prepush_cases.json");
    serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap()
}

fn bin_path() -> String {
    std::env::var("GOODFENCE_TEST_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_goodfence").into())
}

fn file_uri(path: &Path) -> String {
    let text = path.to_string_lossy().replace('\\', "/");
    if text.starts_with('/') { format!("file://{text}") } else { format!("file:///{text}") }
}

fn text(out: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
}

type Entry = (fs::FileType, fs::Permissions, SystemTime, Option<Vec<u8>>);

fn snapshot(root: &Path) -> BTreeMap<PathBuf, Entry> {
    let mut out = BTreeMap::new();
    let mut folders = vec![root.to_owned()];
    while let Some(folder) = folders.pop() {
        for path in fs::read_dir(folder).unwrap().map(|entry| entry.unwrap().path()) {
            let meta = fs::symlink_metadata(&path).unwrap();
            if meta.is_dir() {
                folders.push(path.clone());
            }
            let text = meta.is_file().then(|| Sha256::digest(fs::read(&path).unwrap()).to_vec());
            out.insert(path, (meta.file_type(), meta.permissions(), meta.modified().unwrap(), text));
        }
    }
    out
}

fn check_case(case: &Case, code: i32, output: &str) -> Result<(), String> {
    if output.contains("hunter2secret") || output.contains("https://bob") {
        return Err(format!("case {} ({}): leaked credential in {output}", case.id, case.name));
    }
    let want = case.native.unwrap_or(case.rc);
    if code != want {
        return Err(format!("case {} ({}): expected exit {want}, got {code}: {output}", case.id, case.name));
    }
    // The old program judged a policy of one clone. This one names the way to version 2.
    let note = if (52..=56).contains(&case.id) { Some("goodfence migrate --write") } else { case.note.as_deref().filter(|_| case.native.is_none()) };
    if let Some(note) = note
        && !output.contains(note)
    {
        return Err(format!("case {} ({}): missing note {note:?} in {output}", case.id, case.name));
    }
    Ok(())
}

struct Suite {
    root: PathBuf,
    gitconfig: PathBuf,
    state: PathBuf,
    option: String,
    zero: String,
    cases: Vec<Case>,
    seen: Vec<usize>,
    number: usize,
    remote: String,
    hook: PathBuf,
}

impl Drop for Suite {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

impl Suite {
    fn new(fmt: &str) -> Self {
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("gf-prepush-cases-{fmt}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        #[cfg(unix)]
        let root = fs::canonicalize(root).unwrap();
        let gitconfig = root.join("gitconfig");
        fs::write(&gitconfig, "[user]\nname = tester\nemail = t@example.invalid\n[init]\ndefaultBranch = main\n").unwrap();
        let state = root.join("state");
        Self {
            root,
            gitconfig,
            state,
            option: format!("--object-format={fmt}"),
            zero: "0".repeat(if fmt == "sha1" { 40 } else { 64 }),
            cases: load_cases(),
            seen: Vec::new(),
            number: 0,
            remote: String::new(),
            hook: PathBuf::new(),
        }
    }

    fn cmd(&self, exe: &str, cwd: &Path) -> Command {
        let mut command = Command::new(exe);
        command
            .current_dir(cwd)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", &self.gitconfig)
            .env("GOODFENCE_STATE_DIR", &self.state)
            .env_remove("CI");
        command
    }

    fn git(&self, cwd: &Path, args: &[&str]) -> String {
        let out = self.cmd("git", cwd).args(args).output().unwrap();
        assert!(out.status.success(), "git {args:?}: {}", text(&out));
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    }

    fn write(root: &Path, rel: &str, body: &str) {
        let dest = root.join(rel);
        fs::create_dir_all(dest.parent().unwrap()).unwrap();
        fs::write(dest, body).unwrap();
    }

    fn commit(&self, repo: &Path, body: Option<&str>) -> String {
        if let Some(body) = body {
            Self::write(repo, "pkg/a.py", body);
        }
        self.git(repo, &["add", "-A"]);
        self.git(repo, &["commit", "-qm", "change"]);
        self.git(repo, &["rev-parse", "HEAD"])
    }

    fn publish(&self, repo: &Path, refs: &[&str]) {
        let mut args = vec!["push", "-q", "--no-verify", "origin"];
        if refs.is_empty() {
            args.push("main");
        } else {
            args.extend_from_slice(refs);
        }
        self.git(repo, &args);
    }

    fn setup(&mut self, target: &str, push: bool, local: bool, extra: &str) -> PathBuf {
        self.number += 1;
        let repo = self.root.join(format!("r{}", self.number));
        let remote = self.root.join(format!("b{}.git", self.number));
        self.remote = remote.to_string_lossy().into_owned();
        self.git(&self.root, &["init", "-q", "--bare", &self.option, &self.remote]);
        self.git(&self.root, &["init", "-q", &self.option, repo.to_str().unwrap()]);
        self.git(&repo, &["remote", "add", "origin", &self.remote]);
        if !local {
            Self::write(&repo, ".goodfence/config.toml", &config(target, extra));
            Self::write(&repo, ".goodfence/baseline.toml", BASELINE);
        }
        Self::write(&repo, "ci.yml", "x\n");
        self.commit(&repo, Some("def a():\n    return 1\n"));
        if push {
            self.publish(&repo, &[]);
        }
        if local {
            Self::write(&repo, ".git/info/exclude", ".goodfence/\n");
            Self::write(&repo, ".git/goodfence-attached.json", &format!(r#"{{"mode":"local","schema":1,"target":"{target}"}}"#));
            Self::write(&repo, ".goodfence/config.toml", &config(target, extra).replace("team", "local"));
            Self::write(&repo, ".goodfence/baseline.toml", BASELINE);
            // The person who has the clone accepted it.
            let rows = ["baseline", "config", "variants", "waivers"].map(|name| {
                let file = format!(".goodfence/{name}.toml");
                let digest = fs::read(repo.join(&file)).ok().map(|text| Sha256::digest(text).iter().map(|byte| format!("{byte:02x}")).collect::<String>());
                (file, serde_json::json!({"mode": digest.as_ref().map(|_| "100644"), "present": digest.is_some(), "sha256": digest}))
            });
            let pin = serde_json::json!({"files": BTreeMap::from(rows), "schema": 1});
            Self::write(&repo, ".git/goodfence-policy-pin.json", &pin.to_string());
        }
        let bin = bin_path().replace('\\', "/").replace('\'', "'\\''");
        let hook = repo.join(".git/hooks/pre-push");
        fs::write(
            &hook,
            format!("#!/bin/sh\n'{bin}' hook pre-push \"$@\"\nrc=$?\nprintf 'observed=%d\\n' \"$rc\" >&2\nexit \"$rc\"\n"),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&hook, fs::Permissions::from_mode(0o755)).unwrap();
        }
        self.hook = hook;
        repo
    }

    fn check(&mut self, number: usize, code: i32, output: &str) {
        self.seen.push(number);
        if let Err(msg) = check_case(&self.cases[number - 1], code, output) {
            panic!("{msg}");
        }
    }

    fn push(&mut self, number: usize, repo: &Path, remote: &str, refs: &[&str]) {
        let mut args = vec!["push", remote];
        args.extend_from_slice(refs);
        // Without the push itself, only the hook could have written.
        let common = PathBuf::from(self.git(repo, &["rev-parse", "--path-format=absolute", "--git-common-dir"]));
        let state = || [snapshot(repo), snapshot(&common)];
        let before = state();
        self.cmd("git", repo).args(&args).arg("--dry-run").output().unwrap();
        assert!(state() == before, "case {number}: the hook wrote into the repository");
        let out = self.cmd("git", repo).args(&args).output().unwrap();
        let combined = text(&out);
        let matches: Vec<i32> = [0, 1, 2].into_iter().filter(|c| combined.contains(&format!("observed={c}"))).collect();
        assert!(
            matches.len() == 1 && out.status.success() == (matches[0] == 0),
            "case {number}: matches={matches:?} git_rc={:?}\n{combined}",
            out.status.code()
        );
        self.check(number, matches[0], &combined);
    }

    fn raw(&mut self, number: usize, repo: &Path, data: &str, args: &[&str]) {
        let before = snapshot(repo);
        let mut child = self
            .cmd(&bin_path(), repo)
            .args(["hook", "pre-push"])
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(data.as_bytes()).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(snapshot(repo) == before, "case {number}: the hook wrote into the repository");
        self.check(number, out.status.code().unwrap(), &text(&out));
    }

    fn line(&self, oid: &str, ref_name: &str) -> String {
        format!("HEAD {oid} {ref_name} {}\n", self.zero)
    }

    fn topics(&mut self) {
        let repo = self.setup("origin/main", true, false, "");
        self.git(&repo, &["checkout", "-qb", "topic"]);
        self.commit(&repo, Some(GOOD));
        self.push(1, &repo, "origin", &["topic"]);
        let bad = self.commit(&repo, Some(BAD));
        self.push(2, &repo, "origin", &["topic"]);
        Self::write(&repo, "pkg/a.py", GOOD);
        self.push(3, &repo, "origin", &["topic"]);
        self.git(&repo, &["checkout", "-qf", "main"]);
        self.push(4, &repo, "origin", &["topic"]);
        let raw_ref = format!("{bad}:refs/heads/zz");
        self.push(5, &repo, "origin", &[&raw_ref]);
        fs::remove_dir_all(repo.join(".goodfence")).unwrap();
        self.push(6, &repo, "origin", &["topic"]);
        self.git(&repo, &["checkout", "-q", "--", "."]);
        self.git(&repo, &["tag", "-am", "x", "v1", "topic"]);
        self.push(7, &repo, "origin", &["v1"]);
        let blob = self.git(&repo, &["rev-parse", "main:ci.yml"]);
        self.git(&repo, &["tag", "blob", &blob]);
        self.push(8, &repo, "origin", &["blob"]);
        self.push(9, &repo, "origin", &["main"]);
        self.git(&repo, &["checkout", "-q", "topic"]);
        self.push(10, &repo, "origin", &["main"]);
        self.git(&repo, &["checkout", "-q", "main"]);
        self.push(11, &repo, "origin", &[":topic"]);
        self.publish(&repo, &["main:refs/heads/to-delete"]);
        self.push(12, &repo, "origin", &[":to-delete", "topic"]);
        let deletion = format!("(delete) {} refs/heads/nope {}\n", self.zero, self.zero);
        let remote = self.remote.clone();
        let line = self.line(&bad, "refs/heads/topic");
        let trimmed = line.trim_end_matches('\n');
        let payloads = [
            format!("{deletion}{line}"),
            deletion,
            format!("{trimmed}\r\n"),
            trimmed.to_owned(),
            "junk\n".to_owned(),
        ];
        for (i, data) in payloads.iter().enumerate() {
            self.raw(13 + i, &repo, data, &["origin", &remote]);
        }
        self.raw(18, &repo, "", &["origin"]);
        self.raw(19, &repo, "", &[]);
        self.raw(20, &repo, "", &["--head"]);
        self.git(&repo, &["checkout", "-q", "topic"]);
        self.raw(21, &repo, "", &["--head"]);
        self.raw(22, &repo, "", &[]);
        self.raw(23, &repo, &line, &[]);
        self.git(&repo, &["checkout", "-q", "main"]);
        let main = self.git(&repo, &["rev-parse", "main"]);
        let mut tags = String::new();
        for i in 0..5000 {
            let _ = writeln!(tags, "HEAD {main} refs/tags/t{i} {}", self.zero);
        }
        self.raw(24, &repo, &tags, &["origin", &remote]);
        self.commit(&repo, Some(BAD));
        self.push(25, &repo, "origin", &["main"]);
    }

    fn targets(&mut self) {
        let repo = self.setup("main", true, false, "");
        self.commit(&repo, Some(BAD));
        self.push(26, &repo, "origin", &["main"]);
        self.git(&repo, &["checkout", "-qb", "side"]);
        self.push(27, &repo, "origin", &["side"]);

        let repo = self.setup("origin/main", true, false, "");
        self.commit(&repo, Some(GOOD));
        self.publish(&repo, &[]);
        let loosened = config("origin/main", "").split("protected_globs").next().unwrap().to_owned();
        Self::write(&repo, ".goodfence/config.toml", &loosened);
        Self::write(&repo, "pkg/a.py", "def a():\n    return 3\n");
        self.git(&repo, &["commit", "-qam", "loosen", "--amend"]);
        self.push(28, &repo, "origin", &["+main"]);

        let repo = self.setup("origin/main", true, false, "");
        let other = self.root.join("other");
        let remote = self.remote.clone();
        self.git(&self.root, &["clone", "-q", &remote, other.to_str().unwrap()]);
        self.commit(&other, Some(GOOD));
        self.publish(&other, &[]);
        self.git(&repo, &["commit", "-qm", "z", "--allow-empty"]);
        self.push(29, &repo, "origin", &["+main"]);

        let repo = self.setup("origin/main", true, false, "");
        self.git(&repo, &["checkout", "-qb", "topic"]);
        let bad = self.commit(&repo, Some(BAD));
        let note_line = self.line(&bad, "refs/notes/x");
        self.raw(30, &repo, &note_line, &[]);
        self.push(31, &repo, "origin", &["topic:refs/for/main"]);
        let blob_line = self.line(&self.git(&repo, &["rev-parse", "main:ci.yml"]), "refs/heads/topic");
        self.raw(32, &repo, &blob_line, &[]);
        self.git(&repo, &["checkout", "-qb", "rel", "main"]);
        Self::write(&repo, ".goodfence/config.toml", &config("origin/rel", ""));
        self.commit(&repo, None);
        self.publish(&repo, &["rel"]);
        self.git(&repo, &["checkout", "-q", "topic"]);
        self.push(33, &repo, "origin", &["topic"]);
        Self::write(&repo, ".goodfence/config.toml", &config("origin/nope", ""));
        self.commit(&repo, None);
        self.push(34, &repo, "origin", &["topic"]);

        let repo = self.setup("origin/main", false, false, "");
        self.push(35, &repo, "origin", &["main"]);

        let repo = self.setup("origin/main", false, false, "");
        Self::write(&repo, "pkg/test_a.py", "import pytest\n@pytest.mark.skip\ndef test_a():\n    pass\n");
        self.commit(&repo, None);
        self.push(36, &repo, "origin", &["main"]);

        let repo = self.setup("origin/main", false, false, "");
        self.git(&repo, &["checkout", "-qb", "topic"]);
        self.commit(&repo, Some(GOOD));
        self.push(37, &repo, "origin", &["topic"]);
        self.push(38, &repo, "origin", &["main", "topic"]);

        let repo = self.setup("origin/main", true, false, "");
        let upstream = self.root.join("upstream.git");
        let up = upstream.to_string_lossy().into_owned();
        self.git(&self.root, &["init", "-q", "--bare", &self.option, &up]);
        self.git(&repo, &["remote", "add", "upstream", &up]);
        self.git(&repo, &["push", "-q", "--no-verify", "upstream", "main"]);
        self.push(39, &repo, "upstream", &["main"]);
        self.commit(&repo, Some(BAD));
        self.push(40, &repo, "upstream", &["main"]);
        let remote = self.remote.clone();
        self.push(41, &repo, &remote, &["main"]);
    }

    fn history(&mut self) {
        let repo = self.setup("origin/main", true, false, "");
        self.git(&repo, &["checkout", "-qb", "topic"]);
        Self::write(&repo, "pkg/n.py", "def n():\n    return 1\n");
        self.commit(&repo, None);
        self.git(&repo, &["checkout", "-q", "main"]);
        self.commit(&repo, Some("def a():\n    return 9\n"));
        self.publish(&repo, &[]);
        // An already stored merge must not even have its mtime freshened.
        self.git(&repo, &["merge-tree", "--write-tree", "main", "topic"]);
        self.push(42, &repo, "origin", &["topic"]);
        self.git(&repo, &["checkout", "-q", "topic"]);
        self.commit(&repo, Some(GOOD));
        self.push(43, &repo, "origin", &["topic"]);
        self.commit(&repo, Some(BAD));
        self.push(44, &repo, "origin", &["topic"]);

        let repo = self.setup("origin/main", false, false, "");
        Self::write(&repo, "pkg/old.py", "import os  # noqa: F401\n");
        self.commit(&repo, None);
        self.publish(&repo, &[]);
        Self::write(&repo, ".goodfence/baseline.toml", &format!("{BASELINE}[suppressions]\n\"python:pkg\" = 1\n"));
        self.commit(&repo, None);
        self.publish(&repo, &[]);
        self.git(&repo, &["checkout", "-qb", "topic"]);
        Self::write(&repo, "pkg/n.py", "def n():\n    return 1\n");
        self.commit(&repo, None);
        self.git(&repo, &["checkout", "-q", "main"]);
        Self::write(&repo, "pkg/old.py", "import os\nprint(os)\n");
        Self::write(&repo, ".goodfence/baseline.toml", &format!("{BASELINE}[suppressions]\n\"python:pkg\" = 0\n"));
        self.commit(&repo, None);
        assert!(!self.git(&repo, &["diff", "--name-only", "HEAD~1", "--", ".goodfence"]).is_empty());
        self.publish(&repo, &[]);
        self.push(45, &repo, "origin", &["topic"]);
    }

    fn orphan(&mut self, extra: &str, bad: bool) -> PathBuf {
        let repo = self.setup("origin/main", true, false, extra);
        self.git(&repo, &["checkout", "-q", "--orphan", "gh-pages"]);
        self.git(&repo, &["rm", "-rqf", "."]);
        Self::write(&repo, "index.html", "x");
        Self::write(&repo, "gen.py", if bad { BAD } else { GOOD });
        self.commit(&repo, None);
        repo
    }

    fn authority(&mut self) {
        let repo = self.orphan("", false);
        self.push(46, &repo, "origin", &["gh-pages"]);

        let repo = self.setup("origin/main", true, false, "");
        self.git(&repo, &["checkout", "-qb", "topic"]);
        self.git(&repo, &["rm", "-rq", ".goodfence"]);
        self.commit(&repo, Some(BAD));
        self.push(47, &repo, "origin", &["topic"]);

        let repo = self.setup("origin/main", true, false, "");
        self.git(&repo, &["checkout", "-qb", "weak"]);
        self.commit(&repo, Some(BAD));
        self.publish(&repo, &["weak"]);
        self.git(&repo, &["checkout", "-qb", "topic"]);
        Self::write(&repo, ".goodfence/config.toml", &config("origin/weak", ""));
        self.commit(&repo, None);
        self.push(48, &repo, "origin", &["topic"]);

        let repo = self.orphan(ALLOW, false);
        self.push(49, &repo, "origin", &["gh-pages"]);
        self.push(50, &repo, "origin", &["gh-pages:refs/heads/gh-pages2"]);
        let repo = self.orphan(ALLOW, true);
        self.push(51, &repo, "origin", &["gh-pages"]);
    }

    fn layouts(&mut self) {
        let repo = self.setup("origin/main", true, true, "");
        self.git(&repo, &["checkout", "-qb", "topic"]);
        self.commit(&repo, Some(GOOD));
        self.push(52, &repo, "origin", &["topic"]);
        self.commit(&repo, Some(BAD));
        Self::write(&repo, "pkg/a.py", GOOD);
        self.push(53, &repo, "origin", &["topic"]);
        self.git(&repo, &["checkout", "-q", "--", "."]);
        let linked = self.root.join("linked");
        self.git(&repo, &["worktree", "add", "-q", "-b", "t2", linked.to_str().unwrap()]);
        self.push(54, &linked, "origin", &["t2"]);
        let mut drift = OpenOptions::new().create(true).append(true).open(repo.join(".goodfence/baseline.toml")).unwrap();
        writeln!(drift, "\n# drift").unwrap();
        self.push(55, &repo, "origin", &["topic"]);
        fs::remove_dir_all(repo.join(".goodfence")).unwrap();
        self.push(56, &repo, "origin", &["topic"]);

        for i in [57, 58] {
            let repo = self.setup("origin/main", true, false, "");
            if i == 58 {
                Self::write(&repo, ".git/goodfence-attached.json", r#"{"mode":"team","target":"origin/main"}"#);
            }
            let linked = self.root.join(format!("linked{i}"));
            self.git(&repo, &["worktree", "add", "-q", "-b", "topic", linked.to_str().unwrap()]);
            self.commit(&linked, Some(BAD));
            self.push(i, &linked, "origin", &["topic"]);
        }

        let repo = self.setup("origin/main", true, false, "");
        self.git(&repo, &["checkout", "-qb", "topic"]);
        self.commit(&repo, Some(BAD));
        self.git(&repo, &["checkout", "-q", "main"]);
        let bare = self.root.join("mirror.git");
        let remote = self.remote.clone();
        self.git(&self.root, &["clone", "-q", "--bare", repo.to_str().unwrap(), bare.to_str().unwrap()]);
        self.git(&bare, &["remote", "set-url", "origin", &remote]);
        self.git(&bare, &["fetch", "-q", "origin", "refs/heads/main:refs/remotes/origin/main"]);
        fs::copy(&self.hook, bare.join("hooks/pre-push")).unwrap();
        self.push(59, &bare, "origin", &["topic"]);

        let parent = self.root.join("parent");
        self.git(&self.root, &["init", "-q", &self.option, parent.to_str().unwrap()]);
        self.git(&parent, &["-c", "protocol.file.allow=always", "submodule", "add", "-q", &remote, "sub"]);
        let sub = parent.join("sub");
        self.git(&sub, &["checkout", "-qb", "topic"]);
        self.commit(&sub, Some(BAD));
        let sub_hook = sub.join(self.git(&sub, &["rev-parse", "--git-path", "hooks/pre-push"]));
        fs::copy(&self.hook, sub_hook).unwrap();
        self.push(60, &sub, "origin", &["topic"]);

        let repo = self.setup("origin/main", true, false, "");
        self.git(&repo, &["checkout", "-qb", "topic"]);
        let sub_head = self.git(&sub, &["rev-parse", "HEAD"]);
        let entry = format!("160000,{sub_head},vendor_mod");
        self.git(&repo, &["update-index", "--add", "--cacheinfo", &entry]);
        self.git(&repo, &["commit", "-qm", "gitlink"]);
        self.push(61, &repo, "origin", &["topic"]);
    }

    fn errors(&mut self) {
        let plain = self.root.join("plain");
        self.git(&self.root, &["init", "-q", &self.option, plain.to_str().unwrap()]);
        let line = self.line(&self.commit(&plain, Some(GOOD)), "refs/heads/topic");
        self.raw(62, &plain, &line, &[]);

        let repo = self.setup("origin/main", true, false, "");
        self.git(&repo, &["checkout", "-qb", "topic"]);
        self.commit(&repo, Some(GOOD));
        let shallow = self.root.join("shallow");
        let uri = file_uri(&repo);
        let remote = self.remote.clone();
        self.git(&self.root, &["clone", "-q", "--depth", "1", &uri, shallow.to_str().unwrap()]);
        self.git(&shallow, &["remote", "set-url", "origin", &remote]);
        let shallow_line = self.line(&self.commit(&shallow, Some(BAD)), "refs/heads/topic");
        self.raw(63, &shallow, &shallow_line, &["origin", &remote]);

        let line = self.line(&self.commit(&repo, Some(BAD)), "refs/heads/topic");
        self.raw(64, &repo, &line, &["--root", URL]);
        self.raw(65, &repo, &format!("{URL} junk\n"), &["--root", URL]);
        self.git(&repo, &["config", "remote.origin.url", URL]);
        self.raw(66, &repo, &line, &[URL, URL]);
        let main_line = self.line(&self.git(&repo, &["rev-parse", "main"]), "refs/heads/topic");
        self.raw(67, &repo, &main_line, &["origin", &remote]);
    }
}

fn run_matrix(fmt: &str) {
    let mut suite = Suite::new(fmt);
    suite.topics();
    suite.targets();
    suite.history();
    suite.authority();
    suite.layouts();
    suite.errors();
    assert_eq!(suite.seen, (1..=67).collect::<Vec<_>>());
    assert_eq!(suite.cases.len(), 67);
}

#[test]
fn prepush_matrix_sha1() {
    run_matrix("sha1");
}

#[test]
fn prepush_matrix_sha256() {
    run_matrix("sha256");
}

#[test]
fn runner_rejects_wrong_exit_missing_note_and_leaked_secret() {
    let case = Case { id: 1, name: "probe".into(), rc: 1, native: None, note: Some("policy-mixed".into()) };
    assert!(check_case(&case, 1, "goodfence-policy-mixed").is_ok());
    assert!(check_case(&case, 0, "goodfence-policy-mixed").is_err());
    assert!(check_case(&case, 1, "unrelated").is_err());
    assert!(check_case(&case, 1, "goodfence-policy-mixed hunter2secret").is_err());
    assert!(check_case(&case, 1, "goodfence-policy-mixed https://bob").is_err());
}
