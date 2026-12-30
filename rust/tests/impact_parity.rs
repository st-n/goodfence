#![cfg(unix)]
#![allow(clippy::disallowed_methods)] // The test drives the real binary, Python, git and strace.
//! `P3.1` kill bars that need the real binary or Python: byte-identical counts and attribution, `strace`
//! syscall budgets, child-check non-recording, and Stop pairing end to end (including across engines).
//! Python is `$GOODFENCE_TEST_PYTHON` or `python3`; nothing here is skipped when it is missing.

use goodfence_native::impact::{self, counts};
use serde_json::{Value, json};
use std::io::Write;
use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;
use std::process::{Command, Stdio};
#[cfg(unix)]
use std::process::Output;

#[cfg(unix)]
const BIN: &str = env!("CARGO_BIN_EXE_goodfence");
#[cfg(unix)]
const SUPP: &str = "goodfence-suppression-grown";
#[cfg(unix)]
const CLEAN: &str = "def f():\n    return 1\n";
#[cfg(unix)]
const NOISY: &str = "def f():\n    return 1  # noqa: E501\n";

fn python(script: &str, args: &[&str], stdin: &str) -> String { python_in(script, args, stdin, None) }

fn python_in(script: &str, args: &[&str], stdin: &str, state: Option<&Path>) -> String {
    let py = std::env::var("GOODFENCE_TEST_PYTHON").unwrap_or_else(|_| "python3".into());
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("../src");
    let mut child = Command::new(py)
        .args(["-B", "-c", &format!("import sys; sys.path.insert(0, {:?})\n{script}", src.to_str().unwrap())])
        .args(args).envs(state.map(|p| ("GOODFENCE_STATE_DIR", p))).env_remove("CI").env_remove("GOODFENCE_NO_LOCAL_METRICS")
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::inherit()).spawn().expect("python3 is required");
    let mut pipe = child.stdin.take().unwrap();
    let text = stdin.to_owned();
    let feeder = std::thread::spawn(move || { let _ = pipe.write_all(text.as_bytes()); });
    let out = child.wait_with_output().unwrap();
    feeder.join().unwrap();
    assert!(out.status.success(), "python helper failed");
    String::from_utf8(out.stdout).unwrap()
}

fn lines(text: &str) -> Vec<Value> { text.lines().map(|l| serde_json::from_str(l).unwrap()).collect() }

// ---- 10,000 tables and 1,000 attribution cases, both directions -------------------------------------------

const TABLES_FROM_PYTHON: &str = r#"
import json, random
from goodfence import impact
rng = random.Random(0x14)
def month():
    return f"{rng.randint(1, 9999):04d}-{rng.randint(1, 12):02d}" if rng.random() < 0.5 else f"2026-{rng.randint(1, 12):02d}"
def table():
    keys = set()
    for _ in range(rng.choice([0, 0, 1, 2, 3, 5, 8, 20, 60])):
        keys.add((month(), rng.choice(impact.LANGS), rng.choice(impact.RULES), rng.choice(impact.EVENTS)))
    return {k: rng.choice([1, 2, 7, 255, 65535, impact.COUNT_MAX, rng.randint(1, impact.COUNT_MAX)]) for k in keys}
def mutate(text):
    i, junk = rng.randrange(len(text)), rng.choice('[],"0123456789 -x\n\u00e9')
    return rng.choice([text[:i] + junk + text[i + 1:], text[:i] + text[i + 1:], text[:i] + junk + text[i:], text + junk, junk + text])
def verdict(text):
    try:
        return impact.dump_counts(impact.parse_counts(text)) == text
    except ValueError:
        return False
for _ in range(10000):
    text = impact.dump_counts(table())
    print(json.dumps({"text": text, "ok": True}))
    if text and rng.random() < 0.5:
        bad = mutate(text)
        print(json.dumps({"text": bad, "ok": verdict(bad)}))
"#;

const TABLES_TO_PYTHON: &str = r#"
import json, sys
from goodfence import impact
for line in sys.stdin:
    text = json.loads(line)
    try:
        ok = impact.dump_counts(impact.parse_counts(text)) == text
    except ValueError:
        ok = False
    print(json.dumps(ok))
"#;

/// splitmix64: a fixed, dependency-free generator for the Rust-originated tables.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize { (self.next() % n as u64) as usize }
}

fn rust_table(rng: &mut Rng) -> counts::Counts {
    let mut table = counts::Counts::new();
    for _ in 0..[0, 0, 1, 2, 3, 5, 8, 20, 60][rng.below(9)] {
        let month = if rng.below(2) == 0 { format!("{:04}-{:02}", 1 + rng.below(9999), 1 + rng.below(12)) } else { format!("2026-{:02}", 1 + rng.below(12)) };
        let n = [1, 2, 7, 255, 65_535, counts::COUNT_MAX, 1 + rng.next() % counts::COUNT_MAX][rng.below(7)];
        table.insert((month, counts::LANGS[rng.below(counts::LANGS.len())].into(), counts::RULES[rng.below(counts::RULES.len())].into(), counts::EVENTS[rng.below(counts::EVENTS.len())].into()), n);
    }
    table
}

fn mutate(rng: &mut Rng, text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let (i, junk) = (rng.below(chars.len()), ['[', ']', ',', '"', '0', '9', ' ', '-', 'x', '\n', '\u{e9}'][rng.below(11)]);
    let mut out = chars.clone();
    match rng.below(5) {
        0 => out[i] = junk,
        1 => { out.remove(i); }
        2 => out.insert(i, junk),
        3 => out.push(junk),
        _ => out.insert(0, junk),
    }
    out.into_iter().collect()
}

#[test]
fn ten_thousand_count_tables_round_trip_byte_identically_between_engines() {
    let from_python = lines(&python(TABLES_FROM_PYTHON, &[], ""));
    assert!(from_python.len() >= 10_000);
    for case in &from_python {
        let (text, ok) = (case["text"].as_str().unwrap(), case["ok"].as_bool().unwrap());
        match counts::parse(Some(text.as_bytes())) {
            Ok(table) => assert!(ok && counts::dump(&table) == text, "Rust accepted what Python refused: {text:?}"),
            Err(_) => assert!(!ok, "Rust refused what Python wrote: {text:?}"),
        }
    }
    let mut rng = Rng(0x14);
    let mut texts = Vec::new();
    for _ in 0..10_000 {
        let text = counts::dump(&rust_table(&mut rng));
        if text.len() > 3 && rng.below(2) == 0 { texts.push(mutate(&mut rng, &text)); }
        texts.push(text);
    }
    let sent: String = texts.iter().map(|t| format!("{}\n", json!(t))).collect();
    let verdicts = lines(&python(TABLES_TO_PYTHON, &[], &sent));
    assert_eq!(verdicts.len(), texts.len());
    let (mut accepted, mut refused) = (0, 0);
    for (text, verdict) in texts.iter().zip(&verdicts) {
        let rust_ok = counts::parse(Some(text.as_bytes())).is_ok();
        assert_eq!(rust_ok, verdict.as_bool().unwrap(), "engines disagree on {text:?}");
        if rust_ok { accepted += 1 } else { refused += 1 }
    }
    assert!(accepted >= 10_000 && refused > 1_000, "{accepted} accepted, {refused} refused");
}

const ATTRIBUTION_CASES: &str = r#"
import json, random
from goodfence import impact
rng = random.Random(0x1401)
suffixes = sorted(impact.SUFFIX_LANG) + [".PY", ".Rs", ".WGSL", ".K\u212aS", ".md", ".txt", "", ".", "..py", ".tar.gz"]
names = ["a", "pkg/b", "x/y/z", ".hidden", "dir.d/file", "Cargo", "\u00e9", "a b", "a\u202eb"]
specials = ["Cargo.toml", "x/Cargo.toml", "cargo.toml", "Cargo.toml.bak", "a/Cargo.tomlx", "Cargo.TOML", "sub/dir/Cargo.toml"]
decoys = ["goodfence-other", "", "GOODFENCE-TEST-SKIP-ADDED", "goodfence-test-skip-added "]
def one_file():
    return rng.choice(specials) if rng.random() < 0.15 else rng.choice(names) + rng.choice(suffixes)
cases = []
for _ in range(1000):
    rows = [(rng.choice(impact.RULES[:4] if rng.random() < 0.6 else impact.RULES + tuple(decoys)), one_file()) for _ in range(rng.randint(0, 6))]
    got = impact.attribute([(r, f, "HARD FAIL") for r, f in rows] + [("goodfence-clone-new", "w.py", "WARN")])
    print(json.dumps({"rows": rows, "expected": got and list(got)}))
"#;

#[test]
fn a_thousand_attribution_cases_match_python() {
    let cases = lines(&python(ATTRIBUTION_CASES, &[], ""));
    assert_eq!(cases.len(), 1000);
    let mut attributed = 0;
    for case in &cases {
        let rows: Vec<(&str, &str)> = case["rows"].as_array().unwrap().iter().map(|r| (r[0].as_str().unwrap(), r[1].as_str().unwrap())).collect();
        let got = impact::attribute(rows.iter().copied()).map(|(rule, lang)| json!([rule, lang]));
        let expected = (!case["expected"].is_null()).then(|| case["expected"].clone());
        attributed += usize::from(got.is_some());
        assert_eq!(got, expected, "{rows:?}");
    }
    assert!(attributed > 500);
}

// ---- real repositories ------------------------------------------------------------------------------------

#[cfg(unix)]
struct Scratch(PathBuf);

#[cfg(unix)]
impl Scratch {
    fn new(tag: &str) -> Self {
        use std::os::unix::fs::DirBuilderExt;
        let dir = std::env::temp_dir().join(format!("gf-impact-it-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&dir).unwrap();
        Self(dir)
    }
    fn state(&self) -> PathBuf { self.0.join("state").join("goodfence") }
    fn repo(&self) -> PathBuf { self.0.join("repo") }
    fn counts(&self) -> Option<counts::Counts> {
        std::fs::read(self.state().join("impact").join("counts.json")).ok().map(|raw| counts::parse(Some(&raw)).unwrap())
    }
    fn total(&self, event: &str) -> u64 {
        self.counts().map_or(0, |t| t.iter().filter(|(k, _)| k.3 == event).map(|(_, n)| *n).sum())
    }
    fn consent(&self) {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let dir = self.state().join("impact");
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&dir).unwrap();
        std::fs::write(dir.join("enabled"), "1\n").unwrap();
        std::fs::set_permissions(dir.join("enabled"), std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    fn write(&self, text: &str) { std::fs::write(self.repo().join("pkg/a.py"), text).unwrap(); }
    /// `goodfence` with this scratch state, and no ambient opt-outs.
    fn gf(&self, args: &[&str], envs: &[(&str, &str)], stdin: &str) -> Output {
        let mut cmd = Command::new(BIN);
        cmd.args(args).env("GOODFENCE_STATE_DIR", self.state()).env_remove("CI").env_remove("GOODFENCE_NO_LOCAL_METRICS")
            .envs(envs.iter().copied()).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = cmd.spawn().unwrap();
        child.stdin.take().unwrap().write_all(stdin.as_bytes()).unwrap();
        child.wait_with_output().unwrap()
    }
}

#[cfg(unix)]
impl Drop for Scratch {
    fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
}

#[cfg(unix)]
fn git(repo: &Path, args: &[&str]) {
    let done = Command::new("git").arg("-C").arg(repo).args(args).output().unwrap();
    assert!(done.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&done.stderr));
}

/// A team-mode attached repository on branch `feat`, clean until `write(NOISY)`.
#[cfg(unix)]
fn team_repo(tag: &str) -> Scratch {
    let s = Scratch::new(tag);
    let repo = s.repo();
    std::fs::create_dir_all(repo.join("pkg")).unwrap();
    git(&repo, &["init", "-q", "-b", "main"]);
    git(&repo, &["config", "user.email", "t@example.invalid"]);
    git(&repo, &["config", "user.name", "t"]);
    s.write(CLEAN);
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-qm", "init"]);
    python("from pathlib import Path\nfrom goodfence.agent.attach import run_attach_cli\nimport os\nsys.exit(run_attach_cli(repo=Path(sys.argv[1]), target='main', mode='team'))",
           &[repo.to_str().unwrap()], "");
    git(&repo, &["add", "-A", "-f", ".goodfence"]);
    git(&repo, &["commit", "-qm", "policy"]);
    git(&repo, &["checkout", "-q", "-b", "feat"]);
    std::process::Command::new("chmod").args(["-R", "go-w"]).arg(&s.0).status().unwrap();
    s
}

#[cfg(unix)]
fn exit(out: &Output) -> i32 { out.status.code().unwrap() }

// ---- syscall budget ---------------------------------------------------------------------------------------

#[cfg(unix)]
#[cfg(target_os = "linux")]
fn file_syscalls(s: &Scratch, envs: &[(&str, &str)]) -> std::collections::BTreeMap<String, usize> {
    let log = s.0.join("strace.txt");
    let mut cmd = Command::new("strace");
    cmd.args(["-f", "-qq", "-e", "trace=%file", "-o"]).arg(&log).arg(BIN).args(["check", "--root"]).arg(s.repo())
        .env("GOODFENCE_STATE_DIR", s.state()).env("GOODFENCE_NO_CACHE", "1").env_remove("CI").env_remove("GOODFENCE_NO_LOCAL_METRICS")
        .envs(envs.iter().copied()).stdout(Stdio::null()).stderr(Stdio::null());
    cmd.status().expect("strace is required for the syscall kill bar");
    count_file_syscalls(&std::fs::read_to_string(&log).unwrap())
}

#[cfg(target_os = "linux")]
fn count_file_syscalls(log: &str) -> std::collections::BTreeMap<String, usize> {
    let mut by_name = std::collections::BTreeMap::new();
    for line in log.lines().filter(|l| !l.contains("resumed>")) {
        // A call is `<pid> name(args...`: the word right before the first `(`, spelled like a system call.
        let name = line.split_once('(').map_or("", |(head, _)| head.rsplit(' ').next().unwrap_or(""));
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_') { continue; }
        *by_name.entry(name.to_owned()).or_default() += 1;
        if line.contains("/impact") { *by_name.entry("impact-path".into()).or_default() += 1; }
    }
    by_name
}

#[cfg(unix)]
/// Wave 8c W8C-02: `strace -f` also writes tracer status lines (`???( <detached ...>` when a traced child is
/// released mid-call, `+++ exited` and `--- SIGCHLD` markers). They are not system calls, and whether one appears
/// is a matter of timing, so counting them made the exact budget flaky without making it any stricter.
#[cfg(target_os = "linux")]
#[test]
fn strace_status_lines_are_not_counted_but_every_real_call_still_is() {
    let log = "100 execve(\"/bin/x\", [\"x\"], 0x0) = 0\n\
               100 openat(AT_FDCWD, \"/tmp/s/impact/enabled\", O_RDONLY) = -1 ENOENT (No such file or directory)\n\
               101 newfstatat(AT_FDCWD, \"/tmp/s/a\", 0x7ffd, 0) = 0\n\
               101 openat(AT_FDCWD, \"/tmp/s/b\", O_RDONLY <unfinished ...>\n\
               101 <... openat resumed>) = 3\n";
    let noise = "102 ???( <detached ...>\n103 +++ exited with 0 +++\n100 --- SIGCHLD {si_signo=SIGCHLD, si_code=CLD_EXITED} ---\n\
                 [pid 104] ???( <detached ...>\n";
    let clean = count_file_syscalls(log);
    assert_eq!(clean, [("execve", 1), ("impact-path", 1), ("newfstatat", 1), ("openat", 2)].map(|(k, n)| (k.to_owned(), n)).into());
    assert_eq!(count_file_syscalls(&format!("{log}{noise}")), clean, "tracer status lines add nothing");
    assert_eq!(count_file_syscalls(&format!("{noise}{log}")), clean);
    // The budget is as tight as before: one more real call, of any name, is still one more.
    let one_more = count_file_syscalls(&format!("{log}{noise}105 statx(AT_FDCWD, \"/tmp/s/c\", 0, 0, 0x0) = 0\n"));
    assert_eq!(one_more["statx"], 1);
    assert_eq!(one_more.values().sum::<usize>(), clean.values().sum::<usize>() + 1);
}

#[cfg(target_os = "linux")]
#[test]
fn strace_a_check_without_consent_adds_one_call_whether_it_fails_or_not() {
    let s = team_repo("strace");
    let control = [("GOODFENCE_NO_LOCAL_METRICS", "1")];
    for text in [CLEAN, NOISY] {
        s.write(text);
        let (on, off) = (file_syscalls(&s, &[]), file_syscalls(&s, &control));
        let mut extra = Vec::new();
        for (name, n) in &on {
            let before = off.get(name).copied().unwrap_or(0);
            assert!(*n >= before, "{name}: fewer calls than the control");
            extra.extend(std::iter::repeat_n(name.as_str(), n - before));
        }
        // The single extra call is the no-follow stat of <state>/impact/enabled (and the path counter above it).
        extra.retain(|name| *name != "impact-path");
        assert_eq!(extra.len(), 1, "disabled: exactly one extra file system call, got {extra:?}");
        assert!(["newfstatat", "statx", "lstat", "stat", "fstatat64"].contains(&extra[0]), "{extra:?}");
        assert_eq!(on["impact-path"], 1);
        assert!(!off.contains_key("impact-path"));
    }
    let ci = file_syscalls(&s, &[("CI", "1")]);
    assert!(!ci.contains_key("impact-path"), "CI returns before touching the state directory");
}

// ---- the history of findings ------------------------------------------------------------------------------

#[cfg(unix)]
impl Scratch {
    fn consent_to_episodes(&self) {
        self.consent();
        std::fs::write(self.state().join("impact/enabled"), "2\n").unwrap();
    }
    fn impact(&self) -> Value {
        let out = self.gf(&["impact", "--json", "--root", self.repo().to_str().unwrap()], &[], "");
        assert_eq!(exit(&out), 0, "{}", String::from_utf8_lossy(&out.stderr));
        serde_json::from_slice(&out.stdout).unwrap()
    }
    fn push(&self, to: &str) -> i32 {
        let head = Command::new("git").arg("-C").arg(self.repo()).args(["rev-parse", "HEAD"]).output().unwrap();
        let line = format!("refs/heads/feat {} refs/heads/{to} {}\n", String::from_utf8(head.stdout).unwrap().trim(), "0".repeat(40));
        let mut cmd = Command::new(BIN);
        cmd.args(["hook", "pre-push", "origin", "/nowhere"]).current_dir(self.repo()).env("GOODFENCE_STATE_DIR", self.state())
            .env_remove("CI").env_remove("GOODFENCE_NO_LOCAL_METRICS").stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null());
        let mut child = cmd.spawn().unwrap();
        child.stdin.take().unwrap().write_all(line.as_bytes()).unwrap();
        child.wait().unwrap().code().unwrap()
    }
}

#[cfg(unix)]
#[test]
fn a_stop_a_push_and_a_check_tell_the_story_of_one_finding() {
    let s = team_repo("story");
    s.consent_to_episodes();
    let repo = s.repo();
    git(&repo, &["remote", "add", "origin", "/nowhere"]);
    git(&repo, &["update-ref", "refs/remotes/origin/main", "main"]);
    let root = repo.to_str().unwrap();
    let ends = |v: &Value, table: &str| ["episodes", "open", "repaired", "removed"].map(|key| v[table][0][key].as_u64().unwrap_or(0));
    s.write(NOISY);
    // A new turn does not make a new finding.
    for payload in [r#"{"session_id":"a"}"#, r#"{"session_id":"b","stop_hook_active":false}"#] {
        assert_eq!(exit(&s.gf(&["hook", "stop", "--root", root], &[], payload)), 2);
    }
    assert_eq!(exit(&s.gf(&["check", "--root", root], &[], "")), 1);
    git(&repo, &["commit", "-qam", "noisy"]);
    assert_eq!(s.push("feat"), 1);
    let v = s.impact();
    assert_eq!((v["hooks"][0]["rule"].as_str(), ends(&v, "hooks"), ends(&v, "checks")), (Some(SUPP), [1, 1, 0, 0], [0; 4]), "{v}");
    s.write("def f():\n    return 2\n");
    assert_eq!(exit(&s.gf(&["check", "--root", root], &[], "")), 0);
    let v = s.impact();
    assert_eq!((ends(&v, "hooks"), &v["repaired_before_main"], &v["hooks"][0]["median_runs"]), ([1, 0, 1, 0], &json!(1), &json!(4)), "{v}");
    // The same line comes back, reaches a push to the target, and the whole change is taken back.
    s.write(NOISY);
    git(&repo, &["commit", "-qam", "noisy again", "--allow-empty"]);
    assert_eq!(s.push("main"), 1);
    s.write(CLEAN);
    assert_eq!(exit(&s.gf(&["hook", "stop", "--root", root], &[], r#"{"session_id":"c"}"#)), 0);
    let v = s.impact();
    assert_eq!((ends(&v, "hooks"), &v["repaired_before_main"], &v["removed_before_main"]), ([1, 0, 0, 1], &json!(0), &json!(0)), "{v}");
    assert!(s.counts().is_none(), "the monthly counts belong to the consent from before");
}

#[cfg(unix)]
#[test]
fn a_trial_run_is_left_out_unless_the_state_folder_is_temporary_too() {
    use std::os::unix::fs::PermissionsExt;
    let s = team_repo("trial");
    s.consent_to_episodes();
    s.write(NOISY);
    let root = s.repo();
    let lasting = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("impact-state-{}", std::process::id()));
    let kept = lasting.join("impact");
    std::fs::create_dir_all(&kept).unwrap();
    std::fs::copy(s.state().join("impact/enabled"), kept.join("enabled")).unwrap();
    for path in [&lasting, &kept] { std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap(); }
    let check = |envs: &[(&str, &str)]| assert_eq!(exit(&s.gf(&["check", "--root", root.to_str().unwrap()], envs, "")), 1);
    check(&[("GOODFENCE_STATE_DIR", lasting.to_str().unwrap())]);
    let recorded = kept.join("episodes.json").exists();
    std::fs::remove_dir_all(&lasting).unwrap();
    assert!(!recorded, "the repository is temporary and the state is not");
    let ledger = s.state().join("impact/episodes.json");
    check(&[("PYTEST_CURRENT_TEST", "x")]);
    check(&[("GOODFENCE_HOOK_TEST", "1")]);
    assert!(!ledger.exists(), "tests of goodfence itself");
    check(&[]);
    assert!(ledger.exists());
}

#[cfg(unix)]
#[test]
fn the_history_changes_neither_output_nor_exit_code() {
    let s = team_repo("quiet");
    let root = s.repo();
    for text in [CLEAN, NOISY] {
        s.write(text);
        let _ = std::fs::remove_dir_all(s.state());
        let run = || s.gf(&["check", "--root", root.to_str().unwrap(), "--json"], &[], "");
        let before = run();
        s.consent_to_episodes();
        std::fs::write(s.state().join("impact/episodes.json"), "damaged").unwrap();
        let after = run();
        assert_eq!((exit(&before), before.stdout, before.stderr), (exit(&after), after.stdout, after.stderr));
    }
}

// ---- recording never changes a verdict, and the child never records ----------------------------------------

#[cfg(unix)]
#[test]
fn recording_changes_neither_output_nor_exit_code_and_counts_once() {
    let s = team_repo("outputs");
    s.write(NOISY);
    let root = s.repo();
    let formats = [vec!["check", "--root", root.to_str().unwrap()], vec!["check", "--root", root.to_str().unwrap(), "--json"]];
    let before: Vec<_> = formats.iter().map(|a| s.gf(a, &[], "")).collect();
    assert!(before.iter().all(|o| exit(o) == 1) && s.counts().is_none(), "unconsented: no state written");
    s.consent();
    let after: Vec<_> = formats.iter().map(|a| s.gf(a, &[], "")).collect();
    for (a, b) in before.iter().zip(&after) {
        assert_eq!((exit(a), &a.stdout, &a.stderr), (exit(b), &b.stdout, &b.stderr));
    }
    let table = s.counts().unwrap();
    let (key, n) = table.iter().next().unwrap();
    let (lang, rule, event) = (&key.1, &key.2, &key.3);
    assert_eq!((table.len(), lang.as_str(), rule.as_str(), event.as_str(), *n), (1, "python", SUPP, "blocked", 2));
    for veto in [("CI", "1"), ("GOODFENCE_NO_LOCAL_METRICS", "1")] {
        s.gf(&formats[0], &[veto], "");
    }
    s.gf(&["check", "--root", root.to_str().unwrap(), "--ci", "--target", "main"], &[], "");
    assert_eq!(s.total("blocked"), 2, "vetoed runs and --ci never count");
    s.write(CLEAN);
    assert_eq!(exit(&s.gf(&formats[0], &[], "")), 0);
    assert_eq!(s.total("blocked"), 2, "passing checks earn nothing");
}

#[cfg(unix)]
#[test]
fn a_child_checker_never_double_counts_a_stop_denial() {
    let s = team_repo("child");
    s.consent();
    s.write(NOISY);
    let root = s.repo();
    let stop = |payload: &str| s.gf(&["hook", "stop", "--root", root.to_str().unwrap()], &[], payload);
    assert_eq!(exit(&stop(r#"{"session_id":"s1"}"#)), 2);
    assert_eq!(s.total("blocked"), 1, "the parent records the denial once; the self-exec'd child must not");
    // The child really is configured to stay silent: run exactly what the supervisor runs.
    let child = s.gf(&["check", "--root", root.to_str().unwrap(), "--format", "json", "--workers", "2"], &[("GOODFENCE_NO_LOCAL_METRICS", "1")], "");
    assert_eq!(exit(&child), 1);
    assert_eq!(s.total("blocked"), 1);
}

#[cfg(unix)]
fn session_files(s: &Scratch) -> Vec<PathBuf> {
    let hooks = s.state().join("hook-state");
    std::fs::read_dir(&hooks).unwrap().flat_map(|d| std::fs::read_dir(d.unwrap().path()).unwrap())
        .map(|f| f.unwrap().path()).filter(|p| p.extension().is_some_and(|e| e == "json")).collect()
}

#[cfg(unix)]
#[test]
fn stop_pairs_one_denied_cycle_with_one_clear_and_never_in_the_default_or_new_turn_cases() {
    let s = team_repo("pair");
    s.consent();
    let root = s.repo();
    let stop = |payload: &str| exit(&s.gf(&["hook", "stop", "--root", root.to_str().unwrap()], &[], payload));
    s.write(NOISY);
    assert_eq!((stop(r#"{"session_id":"s1"}"#), stop(r#"{"session_id":"s1"}"#)), (2, 2));
    assert_eq!((s.total("blocked"), s.total("fixed")), (2, 0));
    assert!(session_files(&s).iter().any(|p| std::fs::read_to_string(p).unwrap().contains(&format!("\"impact\":[\"{SUPP}\",\"python\"]"))));
    s.write(CLEAN);
    assert_eq!(stop(r#"{"session_id":"s1"}"#), 0);
    assert_eq!((s.total("blocked"), s.total("fixed")), (2, 1), "one clear pairs the whole denied cycle");
    assert_eq!(stop(r#"{"session_id":"s1"}"#), 0);
    assert_eq!(s.total("fixed"), 1, "a second clear has nothing to pair");
    // The `default` session (no id) is never paired.
    s.write(NOISY);
    assert_eq!(stop(""), 2);
    s.write(CLEAN);
    assert_eq!(stop(""), 0);
    assert_eq!((s.total("blocked"), s.total("fixed")), (3, 1));
    // A new turn (`stop_hook_active: false`) discards the prior attribution instead of pairing it.
    s.write(NOISY);
    assert_eq!(stop(r#"{"session_id":"s2"}"#), 2);
    s.write(CLEAN);
    assert_eq!(stop(r#"{"session_id":"s2","stop_hook_active":false}"#), 0);
    assert_eq!((s.total("blocked"), s.total("fixed")), (4, 1));
    // Consent withdrawn after the denial: the clear records nothing.
    s.write(NOISY);
    assert_eq!(stop(r#"{"session_id":"s3"}"#), 2);
    std::fs::remove_file(s.state().join("impact/enabled")).unwrap();
    s.write(CLEAN);
    assert_eq!(stop(r#"{"session_id":"s3"}"#), 0);
    assert_eq!((s.total("blocked"), s.total("fixed")), (5, 1));
}

#[cfg(unix)]
#[test]
fn pairing_works_across_engines_through_the_shared_session_file() {
    let s = team_repo("cross");
    s.consent();
    let root = s.repo();
    let stop = |payload: &str| exit(&s.gf(&["hook", "stop", "--root", root.to_str().unwrap()], &[], payload));
    // Rust denies, Python takes the seed.
    s.write(NOISY);
    assert_eq!(stop(r#"{"session_id":"x"}"#), 2);
    let script = "import time, json\nfrom pathlib import Path\nfrom goodfence.agent import hook\nrepo = Path(sys.argv[1])\n\
                  target = hook._resolve_hook_state_target(repo)\n\
                  print(json.dumps(hook._reset_session_state(target, sys.argv[2], deadline=time.monotonic() + 30, repo=repo)))\n";
    let canonical = std::fs::canonicalize(&root).unwrap();
    let taken = python_in(script, &[canonical.to_str().unwrap(), "x"], "", Some(&s.state()));
    assert_eq!(serde_json::from_str::<Value>(taken.trim()).unwrap(), json!([SUPP, "python"]));
    // Python denies (seeded by Python), Rust clears and records the pairing.
    let seed = "import time\nfrom pathlib import Path\nfrom goodfence.agent import hook\nrepo = Path(sys.argv[1])\n\
                target = hook._resolve_hook_state_target(repo)\n\
                hook._record_block_counts(target, 'y', 'digest', reset_cycle=False, deadline=time.monotonic() + 30, repo=repo, seed=['goodfence-suppression-grown', 'python'])\n";
    python_in(seed, &[canonical.to_str().unwrap()], "", Some(&s.state()));
    s.write(CLEAN);
    assert_eq!(stop(r#"{"session_id":"y"}"#), 0);
    assert_eq!(s.total("fixed"), 1);
}
