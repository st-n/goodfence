//! The recorded cases of `tests/golden`, and a repository on disk for each of them.

use crate::case::{self, Case, Run, Source, Tree};
use crate::repo::{self, Built};
use goodfence_native::supervisor::{ChildRawOutput, ChildSpec, run_child_with_stdin_and_deadline};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// So many repositories are asked at the same time, by all proofs together.
const PROCESSES: usize = 6;

pub enum Body {
    Case(Box<Case>),
    Source(Source),
}

pub struct Item {
    /// `cases` or `sources`. Both have a file `cpp.txt`.
    pub folder: &'static str,
    /// `layers.txt` or `cpp-imports.txt`.
    pub file: String,
    pub body: Body,
}

impl Item {
    pub fn title(&self) -> &str {
        match &self.body {
            Body::Case(case) => &case.title,
            Body::Source(source) => &source.title,
        }
    }

    /// The name of the case in all files together.
    pub fn key(&self) -> (String, String) {
        (format!("{}/{}", self.folder, self.file), self.title().to_owned())
    }

    /// Where to look: `layers.txt:12 the title`.
    pub fn place(&self) -> String {
        format!("{}:{} {}", self.file, self.runs()[0].line, self.title())
    }

    pub fn runs(&self) -> &[Run] {
        match &self.body {
            Body::Case(case) => &case.runs,
            Body::Source(source) => std::slice::from_ref(&source.run),
        }
    }

    /// Every version of the files.
    pub fn trees(&self) -> Vec<&Tree> {
        match &self.body {
            Body::Case(case) => case.commits.iter().map(|c| &c.tree).chain(&case.index).chain([&case.worktree]).collect(),
            Body::Source(source) => vec![&source.files],
        }
    }

    fn build(&self, prepared: &Path, top: PathBuf) -> Built {
        match &self.body {
            Body::Case(case) => Built::new(case, top),
            Body::Source(source) => Built::copy(prepared, &source.files, top),
        }
    }
}

pub fn folder() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../tests/golden")
}

/// The digest of each file in `list.txt`. The last row is the sum, so a list without it was cut short.
fn listed(list: &str) -> BTreeMap<&str, &str> {
    assert!(list.lines().last().is_some_and(|line| line.starts_with("total ")), "NOT READY: list.txt has no end");
    let rows = list.lines().map(|line| line.split_whitespace().collect::<Vec<_>>());
    rows.filter(|row| row.len() == 11 && !["#", "file"].contains(&row[0])).map(|row| (row[0], row[9])).collect()
}

/// Whether this is the whole recorded file. The list has a digest of its lines without the marks.
fn is_whole(listed: Option<&str>, text: &str) -> bool {
    let mut all = Sha256::new();
    text.lines().filter(|line| !line.starts_with("label ")).for_each(|line| all.update(format!("{line}\n")));
    let digest: String = all.finalize().iter().take(6).map(|byte| format!("{byte:02x}")).collect();
    listed == Some(&*digest)
}

/// The languages with recorded imports. A proof that goes through languages has to ask about each of them.
pub fn languages() -> Vec<String> {
    let list = std::fs::read_to_string(folder().join("list.txt")).expect("the list");
    let name = |file: &&str| Some(file.strip_prefix("sources/")?.strip_suffix("-imports.txt")?.to_owned());
    listed(&list).keys().filter_map(name).collect()
}

/// The cases whose file or title has this text. Fails if there is none, or if a recorded file is not whole.
pub fn items(only: &str) -> Vec<Item> {
    let list = std::fs::read_to_string(folder().join("list.txt")).expect("the list");
    let mut listed = listed(&list);
    let shared = case::read_shared(&folder().join("shared.txt"));
    let text = std::fs::read_to_string(folder().join("shared.txt")).expect("UTF-8");
    assert!(is_whole(listed.remove("shared.txt"), &text), "NOT READY: shared.txt is not the file in list.txt");
    let mut items = Vec::new();
    for kind in ["cases", "sources"] {
        let entries = std::fs::read_dir(folder().join(kind)).expect("the recorded answers");
        let name = |entry: std::io::Result<std::fs::DirEntry>| entry.expect("a file").file_name().into_string().expect("UTF-8");
        let mut names: Vec<String> = entries.map(name).collect();
        names.sort();
        for file in names {
            let text = std::fs::read_to_string(folder().join(kind).join(&file)).expect("UTF-8");
            let known = listed.remove(&*format!("{kind}/{file}"));
            assert!(is_whole(known, &text), "NOT READY: {kind}/{file} is not the file in list.txt");
            let bodies: Vec<Body> = match kind {
                "cases" => {
                    let cases = case::read_cases(&file, &text, &shared);
                    cases.into_iter().map(|case| Body::Case(Box::new(case))).collect()
                }
                _ => case::read_sources(&file, &text).into_iter().map(Body::Source).collect(),
            };
            items.extend(bodies.into_iter().map(|body| Item { folder: kind, file: file.clone(), body }));
        }
    }
    assert!(listed.is_empty(), "NOT READY: recorded files are gone: {listed:?}");
    items.retain(|item| item.file.contains(only) || item.title().contains(only));
    assert!(!items.is_empty(), "NOT READY: no recorded case has the text `{only}`");
    items
}

/// The program of this source tree with its arguments. `PROOF_ENGINE` names another one, separated by spaces.
pub fn engine() -> Vec<String> {
    match std::env::var("PROOF_ENGINE") {
        Ok(text) => text.split_whitespace().map(str::to_owned).collect(),
        Err(_) => vec![env!("CARGO_BIN_EXE_goodfence").into()],
    }
}

/// Runs a program to its end.
pub fn run(command: &[&str], args: &[&str], cwd: &Path, env: Vec<(String, String)>, input: &[u8]) -> ChildRawOutput {
    let spec = ChildSpec {
        exe: command[0].into(),
        args: command[1..].iter().chain(args).map(|arg| (*arg).to_owned()).collect(),
        cwd: cwd.to_owned(),
        env_overrides: env,
        stdout_limit: 64 << 20,
        stderr_limit: 1 << 20,
    };
    let deadline = Instant::now() + Duration::from_secs(300);
    run_child_with_stdin_and_deadline(&spec, Some(input), deadline).expect("the program starts and ends")
}

/// A folder that goes away with the test, also when the test fails.
pub struct Scratch(pub PathBuf);

impl Scratch {
    pub fn new(name: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("proof-{name}-{}-{number}", std::process::id()));
        std::fs::create_dir_all(&folder).expect("create the folder of the repositories");
        Scratch(folder)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Builds repositories in a folder of its own and asks programs about them.
pub struct Workshop {
    scratch: Scratch,
    prepared: PathBuf,
    next: AtomicUsize,
}

impl Workshop {
    pub fn new(name: &str) -> Self {
        let scratch = Scratch::new(name);
        let prepared = repo::prepare(&scratch.0.join("prepared"));
        Workshop { scratch, prepared, next: AtomicUsize::new(0) }
    }

    /// Calls `job` with the repository of the item.
    pub fn with<T>(&self, item: &Item, job: impl FnOnce(&Built) -> T) -> T {
        let built = item.build(&self.prepared, self.scratch.0.join(self.next.fetch_add(1, Ordering::Relaxed).to_string()));
        let answer = job(&built);
        std::fs::remove_dir_all(&built.top).expect("remove the repository");
        answer
    }

    /// The answers of `engine`, one for each command of the item.
    pub fn ask(&self, engine: &[String], item: &Item) -> Vec<Vec<String>> {
        self.with(item, |built| item.runs().iter().map(|run| built.ask(engine, run).0).collect())
    }
}

/// Runs `job` for every item, several at a time. The results keep the order of the items.
///
/// These are no threads of rayon. One of those that waits inside of an item would begin the next item on the same stack.
pub fn each<I: Sync, T: Send>(items: &[I], job: impl Fn(&I) -> T + Sync + Send) -> Vec<T> {
    static TURN: Mutex<()> = Mutex::new(());
    let _turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
    let next = AtomicUsize::new(0);
    let one = || {
        let at = next.fetch_add(1, Ordering::Relaxed);
        items.get(at).map(|item| (at, job(item)))
    };
    let mut done: Vec<(usize, T)> = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..PROCESSES).map(|_| scope.spawn(|| std::iter::from_fn(one).collect::<Vec<_>>())).collect();
        threads.into_iter().flat_map(|thread| thread.join().unwrap_or_else(|panic| std::panic::resume_unwind(panic))).collect()
    });
    done.sort_by_key(|(at, _)| *at);
    done.into_iter().map(|(_, answer)| answer).collect()
}

/// Tests run side by side, and the one that ends first removes its folder.
#[test]
fn corpus_gives_each_workshop_its_own_folder() {
    let (one, other) = (Workshop::new("same"), Workshop::new("same"));
    let prepared = other.prepared.clone();
    drop(one);
    assert!(prepared.exists(), "the folder went away with another workshop");
}

#[test]
fn corpus_notices_what_was_cut_short() {
    let text = "== a\nlabel same\n| exit 0\n== b\n| exit 1\n";
    let whole = listed("sources/a-imports.txt 2 1 0 1 0 0 0 0 f3278cfffaad 1s1t\ntotal 2\n");
    assert_eq!(whole.keys().collect::<Vec<_>>(), [&"sources/a-imports.txt"]);
    let known = whole.get("sources/a-imports.txt").copied();
    assert!(is_whole(known, text) && is_whole(known, &text.replace("same", "todo")), "a mark is not a case");
    for cut in ["", "== a\nlabel same\n| exit 0\n", "== a\nlabel same\n| exit 0\n== b\n"] {
        assert!(!is_whole(known, cut), "{cut:?}");
    }
    assert!(!is_whole(None, text), "a file that is not in the list");
    assert!(std::panic::catch_unwind(|| listed("sources/a-imports.txt 2 1 0 1 0 0 0 0 0 1s1t\n")).is_err(), "half a list");
    assert!(std::panic::catch_unwind(|| items("no case has this text")).is_err(), "a filter that matches nothing");
}
