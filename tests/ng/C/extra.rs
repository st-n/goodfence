//! P2.1: lazy, digest-bound extra-skip reads.
use super::*;
use crate::{
    authority::skips::{ExtraReader, extract_skip_only},
    check::extra_skips::{ExtraSource, collect_extra_skips},
    git::raw::BareCr,
    types::ErrorKind,
};
use std::{borrow::Cow, cell::RefCell, collections::BTreeMap};

#[derive(Default)]
struct Mock {
    cand: BTreeMap<&'static str, &'static [u8]>,
    base: BTreeMap<&'static str, &'static [u8]>,
    /// Candidate symlinks and their targets.
    links: BTreeMap<&'static str, &'static [u8]>,
    bare: BTreeMap<&'static str, BareCr>,
    base_err: BTreeSet<&'static str>,
    reads: RefCell<Vec<String>>,
}
impl ExtraSource for Mock {
    fn cand(&self, p: &str) -> crate::types::FenceResult<Option<Cow<'_, [u8]>>> {
        self.reads.borrow_mut().push(format!("cand:{p}"));
        Ok(self.cand.get(p).map(|b| Cow::Borrowed(*b)))
    }
    fn base(&self, p: &str) -> crate::types::FenceResult<Option<Cow<'_, [u8]>>> {
        self.reads.borrow_mut().push(format!("base:{p}"));
        if self.base_err.contains(p) {
            return Err(crate::git::churn());
        }
        Ok(self.base.get(p).map(|b| Cow::Borrowed(*b)))
    }
    fn new_is_reg(&self, p: &str) -> bool {
        self.cand.contains_key(p)
    }
    fn new_is_link(&self, p: &str) -> bool {
        self.links.contains_key(p)
    }
    fn cand_link(&self, p: &str) -> crate::types::FenceResult<Option<Cow<'_, [u8]>>> {
        self.reads.borrow_mut().push(format!("link:{p}"));
        Ok(self.links.get(p).map(|b| Cow::Borrowed(*b)))
    }
    fn old_is_reg(&self, p: &str) -> bool {
        self.base.contains_key(p)
    }
    fn old_contains(&self, p: &str) -> bool {
        self.base.contains_key(p)
    }
    fn bare_cr(&self, p: &str) -> BareCr {
        self.bare.get(p).copied().unwrap_or(BareCr::Unknown)
    }
}

fn changed(paths: &[&str]) -> BTreeSet<String> {
    paths.iter().map(|p| p.to_string()).collect()
}
fn run(
    m: &Mock,
    paths: &[&str],
    scans: (&Scan, &Scan, Option<&Scan>),
) -> crate::types::FenceResult<authority::ExtraSkips> {
    collect_extra_skips(&changed(paths), scans, &mut BTreeMap::new(), m)
}
fn exempt(path: &str, raw: &[u8]) -> FileFacts {
    let mut f = extract_skip_only(path, raw, classify(path).unwrap().0, classify(path).unwrap().1);
    f.directives.push(DirectiveFact {
        kind: "skip".into(),
        rule: "goodfence-test-skip-exempt".into(),
        line: 1,
        end_line: 0,
        detail: String::new(),
    });
    f
}
const PY: &[u8] = b"def test_one():\n    pass\n\n\ndef test_two():\n    pass\n";

#[test]
fn unknown_bare_cr_is_read_and_a_recorded_answer_is_trusted() {
    let mut m = Mock::default();
    m.cand.extend([("a.md", &b"x\ry\n"[..]), ("b.md", b"x\ry\n"), ("c.md", b"x\ry\n")]);
    m.bare.extend([("b.md", BareCr::Yes), ("c.md", BareCr::No)]);
    let e = Scan::empty();
    let got = run(&m, &["a.md", "b.md", "c.md"], (&e, &e, None)).unwrap();
    // Unknown is read, never assumed `No`; a recorded `Yes`/`No` needs no read.
    assert_eq!(got.bare_cr, changed(&["a.md", "b.md"]));
    assert_eq!(*m.reads.borrow(), ["cand:a.md"]);
}

#[test]
fn a_symlink_target_with_a_bare_cr_is_refused_like_any_other_text() {
    // Wave 8c N-1: the Python engine applies the bare-CR rule to the target blob of a symlink.
    let mut m = Mock::default();
    m.links.extend([("a.txt", &b"a\rb"[..]), ("b.txt", b"a\rb"), ("c.txt", b"a\rb"), ("clean.txt", b"target"), ("pkg/x.py", b"a\rb")]);
    m.bare.extend([("b.txt", BareCr::Yes), ("c.txt", BareCr::No)]);
    let e = Scan::empty();
    let got = run(&m, &["a.txt", "b.txt", "c.txt", "clean.txt", "pkg/x.py"], (&e, &e, None)).unwrap();
    // Unknown is read, never assumed `No`; a recorded `Yes`/`No` needs no read; a lexed name is no exception.
    assert_eq!(got.bare_cr, changed(&["a.txt", "b.txt", "pkg/x.py"]));
    assert_eq!(*m.reads.borrow(), ["link:a.txt", "link:clean.txt", "link:pkg/x.py"]);
    // One odd byte, such as a NUL, switches the rule off in no link and in no file.
    let mut m = Mock::default();
    m.links.insert("bin.txt", b"a\r\0b");
    assert_eq!(run(&m, &["bin.txt"], (&e, &e, None)).unwrap().bare_cr, changed(&["bin.txt"]));
}

#[test]
fn lexed_files_inside_scan_scope_are_not_read_and_protected_misses_are() {
    let mut m = Mock::default();
    m.cand.insert("tests/test_a.py", b"import pytest\n@pytest.mark.skip\ndef test_a(): pass\n");
    let mut after = Scan::empty();
    after.files.push(file("tests/test_a.py", m.cand["tests/test_a.py"]));
    let before = Scan::empty();
    let got = run(&m, &["tests/test_a.py"], (&before, &after, None)).unwrap();
    assert!(got.head.is_empty() && m.reads.borrow().is_empty());
    // Present in `after` but absent from the protected pass: it must be read.
    let protected = Scan::empty();
    let got = run(&m, &["tests/test_a.py"], (&before, &after, Some(&protected))).unwrap();
    assert_eq!(got.head.len(), 1);
    assert_eq!(*m.reads.borrow(), ["cand:tests/test_a.py"]);
}

#[test]
fn base_is_fetched_only_after_a_skip_directive_and_errors_are_not_swallowed() {
    let skip: &[u8] = b"import pytest\n@pytest.mark.skip\ndef test_a(): pass\n";
    let mut m = Mock::default();
    m.cand.insert("third_party/t.py", skip);
    m.base.insert("third_party/t.py", b"def test_a(): pass\n");
    let (e, mut after) = (Scan::empty(), Scan::empty());
    // The base scan covers it (so no base read for a missing-from-before file), but the
    // candidate is out of scope: a skip directive triggers exactly one lazy base fetch.
    let mut before = Scan::empty();
    before.files.push(file("third_party/t.py", b"def test_a(): pass\n"));
    let mut added = BTreeMap::new();
    let got = collect_extra_skips(&changed(&["third_party/t.py"]), (&before, &e, None), &mut added, &m).unwrap();
    assert_eq!(got.head.len(), 1);
    assert_eq!(added["third_party/t.py"], BTreeSet::from([1, 2]));
    assert_eq!(*m.reads.borrow(), ["cand:third_party/t.py", "base:third_party/t.py"]);
    // A plain file with no skip directive never fetches the base.
    let mut m = Mock::default();
    m.cand.insert("third_party/t.py", b"def test_a(): pass\n");
    m.base.insert("third_party/t.py", b"def test_a(): pass\n");
    run(&m, &["third_party/t.py"], (&before, &e, None)).unwrap();
    assert_eq!(*m.reads.borrow(), ["cand:third_party/t.py"]);
    // A base read error refuses the check, in both base paths.
    let mut m = Mock::default();
    m.cand.insert("third_party/t.py", skip);
    m.base.insert("third_party/t.py", b"x");
    m.base_err.insert("third_party/t.py");
    assert_eq!(run(&m, &["third_party/t.py"], (&before, &e, None)).err().unwrap().kind, ErrorKind::ConcurrentChurn);
    after.files.push(file("third_party/t.py", skip));
    let none = Scan::empty();
    assert_eq!(run(&m, &["third_party/t.py"], (&none, &after, None)).err().unwrap().kind, ErrorKind::ConcurrentChurn);
}

#[test]
fn phase_two_runs_only_for_an_exemption_and_deletions_remove_every_signature() {
    let mut m = Mock::default();
    m.cand.insert("tests/test_a.py", b"def test_one():\n    pass\n");
    m.base.extend([("tests/test_a.py", PY), ("tests/test_gone.py", PY), ("tests/test_plain.py", b"X = 1\n")]);
    let (mut before, mut after) = (Scan::empty(), Scan::empty());
    let paths = ["tests/test_a.py", "tests/test_gone.py", "tests/test_plain.py"];
    // The base scan covers all three, so phase 1 has no reason to read them.
    before.files.extend(paths.map(|p| file(p, m.base[p])));
    // No exemption in a changed file: phase 2 does not read anything.
    let quiet = run(&m, &paths, (&before, &after, None)).unwrap();
    assert!(quiet.removed_active.is_empty());
    assert!(m.reads.borrow().iter().all(|r| !r.starts_with("base:")), "{:?}", m.reads.borrow());
    // With one: removed and deleted active tests are reported.
    after.files.push(exempt("tests/test_a.py", m.cand["tests/test_a.py"]));
    m.reads.borrow_mut().clear();
    let got = run(&m, &paths, (&before, &after, None)).unwrap();
    assert_eq!(got.removed_active.len(), 2, "{:?}", got.removed_active);
    let reads = m.reads.borrow();
    // The deleted file and the file with no signatures never fetch a candidate.
    assert!(!reads.contains(&"cand:tests/test_gone.py".into()) && !reads.contains(&"cand:tests/test_plain.py".into()));
    assert!(reads.contains(&"cand:tests/test_a.py".into()));
}

fn git(dir: &Path, args: &[&str]) -> String {
    use crate::supervisor::{ChildSpec, run_child_with_deadline};
    let mut argv: Vec<String> = ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "core.autocrlf=false"]
        .map(String::from)
        .into();
    argv.extend(args.iter().map(|a| a.to_string()));
    let spec = ChildSpec {
        exe: "git".into(),
        cwd: dir.to_path_buf(),
        args: argv,
        env_overrides: vec![("GIT_CONFIG_GLOBAL".into(), "/dev/null".into()), ("GIT_CONFIG_NOSYSTEM".into(), "1".into())],
        stdout_limit: 1 << 20,
        stderr_limit: 1 << 20,
    };
    let out = run_child_with_deadline(&spec, std::time::Instant::now() + std::time::Duration::from_secs(30)).unwrap();
    assert_eq!(out.exit_code, Some(0), "{args:?} {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}
fn blake(b: &[u8]) -> [u8; 32] {
    *blake3::hash(b).as_bytes()
}

#[test]
fn reads_are_bound_to_the_scanned_digest_live_ci_merged_and_base() {
    let temp = Fixture::new();
    let root = &temp.0;
    git(root, &["init", "-q", "-b", "main"]);
    let top: String = (1..=20).map(|i| format!("line{i}\n")).collect();
    fs::write(root.join("t.py"), &top).unwrap();
    fs::write(root.join("e.md"), "a\nb\n").unwrap();
    git(root, &["add", "-A"]);
    git(root, &["commit", "-qm", "base"]);
    git(root, &["checkout", "-qb", "cand"]);
    let head_bytes = top.replace("line20\n", "line20\n@skip\n");
    fs::write(root.join("t.py"), &head_bytes).unwrap();
    git(root, &["commit", "-qam", "cand"]);
    git(root, &["checkout", "-q", "main"]);
    let tip_bytes = top.replace("line1\n", "line1\n# tip\n");
    fs::write(root.join("t.py"), &tip_bytes).unwrap();
    git(root, &["commit", "-qam", "tip"]);
    git(root, &["checkout", "-q", "cand"]);
    let merged_bytes = head_bytes.replace("line1\n", "line1\n# tip\n");
    let (target, head) = (git(root, &["rev-parse", "main"]), git(root, &["rev-parse", "cand"]));
    let wrong = blake(b"not the scanned bytes");
    let churn = |e: crate::types::FenceError| e.kind == ErrorKind::ConcurrentChurn;
    // Live: the worktree bytes, bound by BLAKE3 (an `eol=crlf` checkout hashes as scanned).
    let live = ExtraReader::new(Some(root), false, &target, &head);
    assert_eq!(live.candidate("t.py", &blake(head_bytes.as_bytes())).unwrap(), head_bytes.as_bytes());
    fs::write(root.join("crlf.md"), "a\r\nb\r\n").unwrap();
    assert_eq!(live.candidate("crlf.md", &blake(b"a\r\nb\r\n")).unwrap(), b"a\r\nb\r\n");
    assert!(churn(live.candidate("t.py", &wrong).unwrap_err()));
    assert!(live.candidate("absent.md", &wrong).is_err());
    // `--ci`: the head blob, or with the compared trees the merge, each bound to the recorded digest.
    let ci = ExtraReader::new(Some(root), true, &target, &head);
    assert_eq!(ci.candidate("t.py", &blake(head_bytes.as_bytes())).unwrap(), head_bytes.as_bytes());
    assert!(churn(ci.candidate("t.py", &wrong).unwrap_err()));
    let input = crate::check::objects::inputs(root, "main", true).unwrap();
    let merge = ExtraReader::new(None, true, &target, &head).stored(input.stored.as_ref());
    assert_eq!(merge.candidate("t.py", &blake(merged_bytes.as_bytes())).unwrap(), merged_bytes.as_bytes());
    assert_eq!(merge.base("t.py", &blake(tip_bytes.as_bytes())).unwrap(), tip_bytes.as_bytes());
    assert!(churn(merge.candidate("t.py", &wrong).unwrap_err()));
    assert!(merge.candidate("absent.md", &wrong).is_err());
    assert!(ci.candidate("absent.md", &wrong).is_err());
    // Base: the target tip, bound too; a missing object or path is an error.
    assert_eq!(ci.base("t.py", &blake(tip_bytes.as_bytes())).unwrap(), tip_bytes.as_bytes());
    assert!(churn(ci.base("t.py", &wrong).unwrap_err()));
    assert!(ci.base("absent.md", &wrong).is_err());
    assert!(ExtraReader::new(None, true, &target, &head).base("t.py", &wrong).is_err());
}
