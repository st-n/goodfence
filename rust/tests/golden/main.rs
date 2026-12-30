//! Compares the program with the recorded answers of the Python engine, version 0.18.0.
//!
//! `tests/golden/README.md` describes the files, the labels and the environment variables.

mod cache;
mod case;
mod convert;
mod list;
mod repo;

use case::{Case, Mark, Run, Tree};
use goodfence_native::law::policy2;
use goodfence_native::resolvers::{classify_source, language};
use list::{Row, Rows};
use repo::Built;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

const PROCESSES: usize = 6;
/// The tests of this file take turns, so that `PROCESSES` is the limit for all of them together.
static TURN: Mutex<()> = Mutex::new(());

/// The program under test. `GOLDEN_ENGINE` names another one, with its arguments separated by spaces.
fn engine() -> Vec<String> {
    match std::env::var("GOLDEN_ENGINE") {
        Ok(text) => text.split_whitespace().map(str::to_owned).collect(),
        Err(_) => vec![env!("CARGO_BIN_EXE_goodfence").into()],
    }
}

fn folder() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../tests/golden")
}

/// The files of a folder, each with its name and what `parse` makes of it.
fn files<T>(name: &str, parse: impl Fn(&str, &str) -> T) -> Vec<(String, T)> {
    let entries = std::fs::read_dir(folder().join(name)).expect("the recorded answers");
    let mut paths: Vec<_> = entries.map(|entry| entry.expect("a file").path()).collect();
    paths.sort();
    let parse = |path: &PathBuf| {
        let text = std::fs::read_to_string(path).expect("UTF-8");
        let name = path.file_name().expect("a name").to_string_lossy().into_owned();
        let parsed = parse(&name, &text);
        (name, parsed)
    };
    paths.iter().map(parse).collect()
}

fn read<T>(name: &str, parse: impl Fn(&str, &str) -> Vec<T>) -> Vec<T> {
    files(name, parse).into_iter().flat_map(|(_, items)| items).collect()
}

/// `GOLDEN_ONLY` selects by file, title or a part of the recorded answer.
fn selected(file: &str, title: &str, run: &Run) -> bool {
    let only = std::env::var("GOLDEN_ONLY").unwrap_or_default();
    file.contains(&only) || title.contains(&only) || run.answer.iter().any(|line| line.contains(&only))
}

fn rule(line: &str) -> Option<&str> {
    let line = ["HARD FAIL ", "WARN ", "NOTICE "].iter().find_map(|severity| line.strip_prefix(severity))?;
    line.split(' ').next()
}

/// The answer of a program that never reports the rule `off`.
fn without_rule(answer: &[String], off: &str) -> Vec<String> {
    let mut left: Vec<String> = answer.iter().filter(|line| rule(line) != Some(off)).cloned().collect();
    if left[0] == "exit 1" && !left.iter().any(|line| line.starts_with("HARD FAIL ")) {
        left[0] = "exit 0".into();
    }
    left
}

/// `NOTICE * file symbol` in a recorded answer leaves open which rule gives the notice, and at which line.
/// Returns the answer with these words in place of the notices that fit.
fn open_notices(answer: Vec<String>, recorded: &[String]) -> Vec<String> {
    let general = |line: &String| {
        let rest = line.strip_prefix("NOTICE ")?.split_once(' ')?.1;
        let (place, symbol) = rest.split_once(' ')?;
        Some(format!("NOTICE * {} {symbol}", place.rsplit_once(':')?.0)).filter(|line| recorded.contains(line))
    };
    let mut answer: Vec<String> = answer.into_iter().map(|line| general(&line).unwrap_or(line)).collect();
    answer.dedup();
    answer
}

struct Outcome {
    label: String,
    mark: Mark,
    equal: bool,
    /// The program lets the change pass, but the recorded answer blocks it.
    passes: bool,
    file: String,
    line: usize,
    /// Rules whose finding this equal answer needs.
    rules: Vec<String>,
    /// What to print if the answers differ.
    difference: String,
    /// Place, answer and reason of the program, for `GOLDEN_DUMP`.
    row: serde_json::Value,
}

fn ask(file: &str, title: &str, run: &Run, built: &Built, engine: &[String]) -> Outcome {
    let (got, reason) = built.ask(engine, run);
    let got = open_notices(got, &run.answer);
    let equal = got == run.answer;
    // `facts` only says what it reads. It does not judge a change.
    let judges = run.args[0] != "facts" && !run.decided;
    let passes = judges && got[0] == "exit 0" && run.answer[0] != "exit 0";
    let rules: BTreeSet<&str> = got.iter().filter_map(|line| rule(line)).collect();
    let rules = rules.into_iter().filter(|rule| equal && without_rule(&got, rule) != run.answer).map(str::to_owned).collect();

    let (mut lost, mut new) = (run.answer.clone(), got.clone());
    lost.retain(|line| new.iter().position(|other| other == line).map(|i| new.remove(i)).is_none());
    let mut difference = format!("{file}:{} {title}\n    goodfence {}\n", run.line, run.args.join(" "));
    difference.extend(lost.iter().take(12).map(|line| format!("    - {line}\n")));
    difference.extend(new.iter().take(12).map(|line| format!("    + {line}\n")));
    difference.extend(reason.lines().take(2).map(|line| format!("    reason: {line}\n")));
    let row = serde_json::json!({"file": file, "line": run.line, "answer": got, "reason": reason});
    Outcome { label: run.label.clone(), mark: run.mark, equal, passes, file: file.into(), line: run.line, rules, difference, row }
}

/// The language whose rules a file has.
fn lang_of(path: &str) -> Option<&'static str> {
    match path.rsplit_once('.')?.1 {
        "sh" | "bash" => Some("shell"),
        "ps1" | "psm1" | "psd1" => Some("powershell"),
        "asmdef" | "asmref" => Some("csharp"),
        _ => classify_source(path).map(|(dialect, _)| language(dialect)),
    }
}

const NO_CHANGE: &str = "it changes no file that is judged";
/// These cases ask on purpose what is said about a fault that the target has already, so they change no judged file.
const ASK_ABOUT_THE_TARGET: [&str; 5] = [
    // The lock file is missing on both sides, and the warning says so.
    "cargo-lock.txt: genuine local only mode pin authority and c99, state 5",
    // The lock file is broken on both sides, and the warning says so.
    "cargo-lock.txt: equal malformed and multipath finding overflow",
    // The target lacks the command already, and the warning says so.
    "gate-configs.txt: python rust differential parity (ci_req_if_false_miss-base_files20-[ci.required]\\ required_commands = [\\\"pytest\\\")",
    // The import is in the target already, and the warning says so.
    "layer-policy.txt: exact waiver expiry unused and missing coverage exit",
    // The copy is in the target already, and nothing is said when its exception has expired.
    "renames.txt: self authority honors waiver through expiry",
];

/// Why no program can fail an answer that is silent by a decision, although v0.18.0 blocked. `None` if one can.
/// `text` is the file of the case.
fn asks_nothing(text: &str, case: &Case, run: &Run) -> Option<&'static str> {
    let before = text.lines().skip(run.line).take_while(|line| !line.starts_with("exit ")).filter_map(|line| line.strip_prefix("# v0.18.0: "));
    let place = |line: &'_ str| Some(line.strip_prefix("HARD FAIL ").or(line.strip_prefix("error "))?.split_once(' ')?.1.to_owned());
    let places: Vec<String> = before.filter_map(place).collect();
    if run.args[0] != "check" || run.answer[0] != "exit 0" || places.is_empty() {
        return None;
    }
    let commit = |name: &str| {
        // `{commit-2}` in a run, `commit 2` as HEAD.
        let number = name.trim_matches(['{', '}']).strip_prefix("commit").and_then(|rest| rest.strip_prefix(['-', ' '])).and_then(|number| number.parse().ok());
        let mut commits = (1..).zip(&case.commits);
        commits.find(|(i, commit)| number == Some(*i) || commit.refs.iter().any(|one| one == name)).map(|(_, commit)| &commit.tree)
    };
    let change = if run.args.iter().any(|arg| arg == "--ci") { commit(&case.head) } else { Some(&case.worktree) };
    let Some(change) = change else { return Some("nobody knows its HEAD") };
    let files = change.iter().map(|(path, entry)| (path.clone(), entry.data.clone())).collect();
    let Ok(Some(rules)) = policy2::read(&files) else { return Some("nobody can read its settings") };
    let words: Vec<&str> = run.args.iter().flat_map(|arg| arg.splitn(2, '=')).collect();
    let named = words.iter().position(|arg| *arg == "--target" || *arg == "--base").map(|i| words[i + 1]);
    let base = named.or(rules.config.target.as_deref()).and_then(|name| commit(if name == "HEAD" { &case.head } else { name }));
    let Some(base) = base else { return Some("nobody knows its target") };
    let named: Vec<&str> = places.iter().filter_map(|place| place.split(':').next()).collect();
    // A file without a language is judged if v0.18.0 named it: a lock file, or the settings of a tool.
    let is_judged = |path: &str| match lang_of(path) {
        _ if !rules.config.includes(path) => false,
        Some(lang) => rules.config.languages().contains(lang),
        None => named.contains(&path),
    };
    let is_changed = |path: &&String| base.get(*path) != change.get(*path);
    let mut changed = base.keys().chain(change.keys()).filter(is_changed);
    if !changed.any(|path| path == ".goodfence/config.toml" || !path.starts_with(".goodfence/") && is_judged(path)) {
        return Some(NO_CHANGE);
    }
    // A warning about the file shows that it is judged.
    let is_told = |path: &str| run.answer.iter().any(|line| line.contains(path));
    let is_left_out = named.iter().any(|path| !path.starts_with(".goodfence/") && !is_judged(path) && !is_told(path));
    is_left_out.then_some("its settings leave out the file that v0.18.0 named")
}

/// A folder that goes away with the test, also when the test fails.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("golden-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&folder).expect("create the folder of the repositories");
        Scratch(folder)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Whether a system can store the files: Windows refuses some names and links, and Windows and macOS do not
/// distinguish upper and lower case.
fn storable(system: &str, trees: &[&Tree]) -> bool {
    let refused = |name: &str| {
        let part = |part: &str| part.ends_with(['.', ' ']) || part.contains(|c: char| c.is_control() || "<>:\"|?*\\".contains(c));
        name.split('/').any(part)
    };
    trees.iter().all(|tree| {
        let folded: BTreeSet<String> = tree.keys().map(|name| name.to_lowercase()).collect();
        let windows = tree.iter().any(|(name, entry)| refused(name) || entry.mode == "120000");
        !matches!(system, "windows" | "macos") || folded.len() == tree.len() && !(system == "windows" && windows)
    })
}

/// Takes out the questions that depend on what a person accepted, if the system has no terminal for that, and names them.
/// `--ci` never looks at it, so these questions of the same cases stay.
fn leave_out_terminal(system: &str, cases: &mut Vec<Case>) -> Vec<String> {
    let mut left = Vec::new();
    if !repo::has_terminal(system) {
        for case in cases.iter_mut().filter(|case| case.outside.contains_key("accepted.toml")) {
            let (kept, gone): (_, Vec<Run>) = std::mem::take(&mut case.runs).into_iter().partition(|run| run.args.iter().any(|arg| arg == "--ci"));
            case.runs = kept;
            left.extend(gone.iter().map(|run| format!("{}:{} {}", case.file, run.line, case.title)));
        }
        cases.retain(|case| !case.runs.is_empty());
        println!("{} questions left out: this system has no terminal for a person who accepts: {left:#?}", left.len());
    }
    left
}

/// What the files hold now, in the form of the list.
fn rows() -> Rows {
    let shared_text = std::fs::read_to_string(folder().join("shared.txt")).expect("shared texts");
    let shared = case::read_shared(&folder().join("shared.txt"));
    let row = |text: &str, items: Vec<(Vec<&Tree>, Vec<&Run>)>| {
        let runs = || items.iter().flat_map(|(_, runs)| runs);
        let refused = |system: &str| items.iter().filter(|(trees, _)| !storable(system, trees)).count();
        Row {
            cases: items.len(),
            decided: runs().filter(|run| run.decided).count(),
            windows: refused("windows"),
            macos: refused("macos"),
            contents: list::contents(text),
            marks: runs().map(|run| run.mark).collect(),
        }
    };
    let cases = files("cases", |file, text| {
        let cases = case::read_cases(file, text, &shared);
        row(text, cases.iter().map(|case| (case.trees(), case.runs.iter().collect())).collect())
    });
    let sources = files("sources", |file, text| {
        let sources = case::read_sources(file, text);
        row(text, sources.iter().map(|source| (vec![&source.files], vec![&source.run])).collect())
    });
    let mut rows = Rows::from([("shared.txt".to_owned(), row(&shared_text, Vec::new()))]);
    rows.extend(cases.into_iter().map(|(name, row)| (format!("cases/{name}"), row)));
    rows.extend(sources.into_iter().map(|(name, row)| (format!("sources/{name}"), row)));
    rows
}

/// `GOLDEN_UPDATE`: `1` marks solved answers and writes the list, `edited` also accepts what somebody changed by hand.
fn update() -> Option<String> {
    let update = std::env::var("GOLDEN_UPDATE").ok()?;
    assert!(update == "1" || update == "edited", "GOLDEN_UPDATE is `1` or `edited`");
    assert!(std::env::var_os("GOLDEN_ENGINE").is_none(), "only the program of this source tree sets the marks");
    if !cfg!(target_os = "linux") {
        panic!("the marks say what the program answers on Linux");
    }
    Some(update)
}

/// Runs `job` for every item, each with a folder of its own. The outcomes keep the order of the items.
fn for_each<T: Sync>(scratch: &Scratch, items: &[T], job: impl Fn(&T, PathBuf) -> Vec<Outcome> + Sync) -> Vec<Outcome> {
    // Git would use these instead of the repository of the case.
    for name in ["GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY"] {
        assert!(std::env::var_os(name).is_none(), "unset {name} for this test");
    }
    let next = AtomicUsize::new(0);
    let done = Mutex::new(BTreeMap::new());
    std::thread::scope(|scope| {
        for _ in 0..PROCESSES {
            scope.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(item) = items.get(i) else { break };
                    let folder = scratch.0.join(i.to_string());
                    let outcomes = job(item, folder.clone());
                    std::fs::remove_dir_all(folder).expect("remove the repository");
                    done.lock().expect("no panic").insert(i, outcomes);
                }
            });
        }
    });
    done.into_inner().expect("no panic").into_values().flatten().collect()
}

/// Prints the holes and the numbers for each label. Fails if an answer and its label do not agree.
fn report(name: &str, start: Instant, outcomes: &[Outcome]) {
    assert!(!outcomes.is_empty(), "no case has the text of GOLDEN_ONLY");
    let texts = |wanted: &dyn Fn(&Outcome) -> bool| -> String {
        outcomes.iter().filter(|outcome| wanted(outcome)).map(|outcome| outcome.difference.as_str()).collect()
    };
    let holes = texts(&|outcome| outcome.mark == Mark::Hole && !outcome.equal);
    if !holes.is_empty() {
        println!("golden {name}: HOLES, the program lets these changes pass (- recorded, + now):\n{holes}");
    }
    let mut labels: BTreeMap<(usize, &str), [usize; 2]> = BTreeMap::new();
    for outcome in outcomes {
        let place = [1, 0, 2, 3][outcome.mark as usize];
        labels.entry((place, outcome.label.as_str())).or_default()[usize::from(!outcome.equal)] += 1;
    }
    let kept = outcomes.iter().filter(|outcome| outcome.mark == Mark::Same).count();
    println!("golden {name}: {} answers in {:.1} s, the test holds {kept}", outcomes.len(), start.elapsed().as_secs_f32());
    println!("   equal  different  label");
    for ((_, label), [equal, different]) in &labels {
        println!("{equal:>8} {different:>10}  {label}");
    }
    if let Some(folder) = std::env::var_os("GOLDEN_DUMP") {
        let rows: String = outcomes.iter().map(|outcome| outcome.row.to_string() + "\n").collect();
        std::fs::write(Path::new(&folder).join(format!("{name}.jsonl")), rows).expect("write the answers");
    }
    if std::env::var_os("GOLDEN_SHOW").is_some() {
        println!("{}", texts(&|outcome| !outcome.equal && matches!(outcome.mark, Mark::Todo | Mark::Dropped)));
    }
    let lost = texts(&|outcome| !outcome.equal && outcome.mark == Mark::Same);
    assert!(lost.is_empty(), "answers differ (- recorded, + now):\n{lost}");
    let new = texts(&|outcome| outcome.passes && outcome.mark == Mark::Todo);
    assert!(new.is_empty(), "the program lets these changes pass, so they are a `hole` and not a `todo`:\n{new}");

    // The marks belong to the program of this source tree on Linux.
    if std::env::var_os("GOLDEN_ENGINE").is_some() || !cfg!(target_os = "linux") {
        return;
    }
    let solved: Vec<&Outcome> = outcomes.iter().filter(|outcome| outcome.equal && outcome.mark != Mark::Same).collect();
    if update().is_some() {
        let mut lines: BTreeMap<&str, BTreeSet<usize>> = BTreeMap::new();
        for outcome in &solved {
            lines.entry(&outcome.file).or_default().insert(outcome.line);
        }
        let folder = folder().join(if name == "sources" { "sources" } else { "cases" });
        for (file, lines) in lines {
            list::mark_same(&folder.join(file), &lines);
        }
        println!("golden {name}: {} answers have the label `same` now", solved.len());
        settle_list();
        return;
    }
    let places: String = solved.iter().map(|outcome| format!("{}:{} {}\n", outcome.file, outcome.line, outcome.label)).collect();
    assert!(places.is_empty(), "{} answers are solved; `GOLDEN_UPDATE=1 cargo test golden` marks them:\n{places}", solved.len());
}

fn settle_list() {
    list::settle(&folder().join("list.txt"), &rows(), update().as_deref()).unwrap_or_else(|why| panic!("{why}"));
}

/// The files hold what the list says: no case is gone, new, renamed or changed, and no mark either.
#[test]
fn golden_list() {
    let _turn = TURN.lock();
    settle_list();
}

/// Every way in which a recorded answer can get lost changes the list, and only solved answers pass as an update.
#[test]
fn golden_list_notices_losses() {
    let row = |text: &str| {
        let sources = case::read_sources("a.txt", text);
        let marks = sources.iter().map(|source| source.run.mark).collect();
        Row { cases: sources.len(), contents: list::contents(text), marks, ..Row::default() }
    };
    let (one, two) = ("== one\n+ a.py\n| x\nlabel same\nexit 0\n\n", "== two\n+ b.py\n| y\nlabel todo: git\nexit 1\n");
    let whole = one.to_owned() + two;
    let list = list::text(&Rows::from([("a.txt".to_owned(), row(&whole))]));
    let beyond = |name: &str, text: &str| {
        let rows = Rows::from([(name.to_owned(), row(text))]);
        assert!(list::text(&rows) != list, "the list does not notice:\n{text}");
        !list::beyond_solved(&list, &rows).is_empty()
    };
    assert!(!beyond("a.txt", &whole.replace("todo: git", "same")), "a solved answer is an update");
    assert!(beyond("a.txt", one), "a case is gone");
    assert!(beyond("b.txt", &whole), "the file has another name");
    assert!(beyond("a.txt", &whole.replace("== two", "== three")), "a case has another name");
    assert!(beyond("a.txt", &whole.replace("exit 1", "exit 0")), "an answer changed");
    assert!(beyond("a.txt", &whole.replace("label same", "label todo: git")), "an answer is not held any more");
    let swapped = whole.replace("todo: git", "SAME").replace("label same", "label todo: git").replace("SAME", "same");
    assert!(beyond("a.txt", &swapped), "one solved answer does not pay for another");
    assert!(!list::beyond_solved(&list, &Rows::new()).is_empty(), "the file is gone");
    for bad in ["", &(one.to_owned() + one), &whole.replace("== two", "== "), &whole.replace("+ b.py\n| y\n", "")] {
        let read = std::panic::catch_unwind(|| case::read_sources("a.txt", bad).len());
        assert!(read.is_err(), "the reader accepts an empty file, a name twice, no name or no source:\n{bad}");
    }
}

#[test]
fn golden_repositories() {
    let _turn = TURN.lock();
    let start = Instant::now();
    let engine = engine();
    let shared = case::read_shared(&folder().join("shared.txt"));
    let mut cases = read("cases", |file, text| case::read_cases(file, text, &shared));
    cases.retain(|case| case.runs.iter().any(|run| selected(&case.file, &case.title, run)));
    let all = cases.len();
    cases.retain(|case| storable(std::env::consts::OS, &case.trees()));
    println!("{} of {all} cases left out: this system cannot store their files", all - cases.len());
    leave_out_terminal(std::env::consts::OS, &mut cases);
    let outcomes = for_each(&Scratch::new("repositories"), &cases, |case, folder| {
        let built = Built::new(case, folder);
        case.runs.iter().map(|run| ask(&case.file, &case.title, run, &built, &engine)).collect()
    });
    let rules: BTreeSet<&String> = outcomes.iter().flat_map(|outcome| &outcome.rules).collect();
    println!("rules that an equal answer needs: {}", rules.len());
    report("repositories", start, &outcomes);
}

/// A recorded refusal of a command that is gone holds only for this reason, and for no other exit code 2.
#[test]
fn golden_removed_commands_have_their_own_cause() {
    let _turn = TURN.lock();
    let runs = ["rekey --preview --target missing", "waive", "variant add", "policy", "unheard-of"].map(|args| {
        format!("-- run {args}\nlabel same\nexit 2 (the command is gone)\n")
    });
    let text = format!("== gone\n-- commit 1: main\n+ a.py\n| x = 1\n-- HEAD main\n{}", runs.concat());
    let [case] = &case::read_cases("a.txt", &text, &Default::default())[..] else { panic!("one case") };
    let scratch = Scratch::new("gone");
    let built = Built::new(case, scratch.0.join("repository"));
    let equal = case.runs.iter().map(|run| built.ask(&engine(), run).0 == run.answer);
    assert_eq!(equal.collect::<Vec<_>>(), [true, true, true, true, false]);
}

/// A decision may take a finding out of an answer, but then the case has to ask something else.
#[test]
fn golden_silent_answers_can_fail() {
    let shared = case::read_shared(&folder().join("shared.txt"));
    let dead = |file: &str, text: &str| -> Vec<String> {
        let cases = case::read_cases(file, text, &shared);
        let runs = cases.iter().flat_map(|case| case.runs.iter().map(move |run| (case, run)));
        runs.filter_map(|(case, run)| Some(format!("{file}: {}: {}", case.title, asks_nothing(text, case, run)?))).collect()
    };
    let mut found = read("cases", dead);
    found.dedup();
    assert_eq!(found, ASK_ABOUT_THE_TARGET.map(|case| format!("{case}: {NO_CHANGE}")));

    // The change writes `file`, and the answer has `told` besides its exit code.
    let changes = |file: &str, settings: &str, target: &str, was: &str, told: &str| {
        let policy = format!("+ .goodfence/config.toml\n| schema = 2\n| {settings}\n");
        let run = format!("-- run check --ci --target{target}\nlabel same\ndecided: so\n# v0.18.0: {was}\nexit 0\n{told}");
        let text = format!("== a\n-- commit 1: main\n{policy}-- commit 2: topic\n+ {file}\n| x = 1\n-- HEAD topic\n{run}");
        !dead("a.txt", &text).is_empty()
    };
    let planted = |settings: &str, target: &str, was: &str| changes("lib/a.py", settings, &format!(" {target}"), was, "");
    let skip = "HARD FAIL goodfence-test-skip-added lib/a.py:1 x";
    assert!(!planted("", "main", skip) && !planted("exclude_dirs = [\"lib\"]", "topic", "WARN goodfence-parse-limit a:1 x"));
    assert!(planted("", "topic", skip) && planted("", "HEAD", skip), "a state is compared with itself");
    assert!(planted("exclude_dirs = [\"lib\"]", "main", skip), "the folder is left out");
    assert!(planted("languages = [\"rust\"]", "main", "error goodfence-test-skip-added lib/a.py:1"), "the language is off");
    assert!(planted("", "nobody", skip), "a target that nobody knows");

    let warning = "WARN goodfence-test-skip-added lib/a.py:1 x\n";
    assert!(!changes("lib/a.py", "", " main", skip, warning));
    assert!(changes("lib/a.py", "", " topic", skip, warning), "a warning does not stand for a change");
    assert!(changes("lib/a.py", "", "=topic", skip, ""), "a target behind `=`");
    for unjudged in [".goodfence/baseline.toml", ".goodfence/dummy", "README.md", "lib/a_pb2.py"] {
        assert!(changes(unjudged, "", " main", skip, ""), "nobody judges {unjudged}");
    }
    let (python, both) = ("languages = [\"python\"]", "languages = [\"python\", \"shell\", \"powershell\"]");
    for script in ["ci.sh", "ci.ps1"] {
        let was = format!("HARD FAIL goodfence-ci-bypass {script}:1 x");
        assert!(changes(script, python, " main", &was, ""), "the language of {script} is off");
        assert!(!changes(script, both, " main", &was, ""));
    }
    let lock = "HARD FAIL goodfence-lockfile-malformed Cargo.lock:1 Cargo.lock";
    assert!(!changes("Cargo.lock", "", " main", lock, "") && changes("Cargo.lock", "", " main", skip, ""));
}

/// A case about names that this system refuses is built all the same, and its repository keeps nothing of how.
#[test]
fn golden_objects_hold_every_name() {
    let _turn = TURN.lock();
    let names = [".g\u{200c}it/a.py", "a/con.py", "git~1/a.py", "tests/test_dq\"y.py"];
    let lines = |sign: &str| names.map(|name| format!("{sign} {}\n", serde_json::json!(name))).concat();
    let text = format!("== names\n-- commit 1: main\n{}-- HEAD main\n-- worktree\n{}-- run facts\nlabel same\nexit 0\n", lines("+"), lines("-"));
    let [case] = &case::read_cases("a.txt", &text, &Default::default())[..] else { panic!("one case") };
    let scratch = Scratch::new("names");
    let built = Built::new(case, scratch.0.join("repository"));
    for list in [&["ls-tree", "-r", "-z", "--name-only", "HEAD"][..], &["ls-files", "-z"]] {
        let out = repo::start_with_state("git", list.iter().map(|arg| (*arg).to_owned()).collect(), &built.top, &built.top, b"");
        assert_eq!(String::from_utf8_lossy(&out.stdout).split_terminator('\0').collect::<Vec<_>>(), names, "{list:?}");
    }
    let config = std::fs::read_to_string(built.top.join("repo/.git/config")).expect("the settings");
    assert!(!config.contains("protect"), "the program is asked under other settings:\n{config}");
}

/// Without a terminal exactly these questions stay open. More of them would be answers that nobody checks.
#[test]
fn golden_terminal_leaves_out_no_more() {
    let shared = case::read_shared(&folder().join("shared.txt"));
    let count = |cases: &[Case]| cases.iter().map(|case| case.runs.len()).sum::<usize>();
    for (system, wanted) in [("linux", 0), ("windows", 40), ("macos", 40)] {
        let mut cases = read("cases", |file, text| case::read_cases(file, text, &shared));
        let all = count(&cases);
        let left = leave_out_terminal(system, &mut cases);
        assert_eq!((left.len(), all - count(&cases)), (wanted, wanted), "{system}: {left:#?}");
    }
}

/// Windows keeps some names for its devices, with every ending, and gives no answer about such a file.
#[test]
fn golden_names_belong_to_no_device() {
    let is_device = |part: &str| {
        let name = part.split('.').next().unwrap_or_default().to_lowercase();
        ["con", "prn", "aux", "nul"].contains(&&*name) || ["com", "lpt"].contains(&name.trim_end_matches(|c: char| c.is_ascii_digit())) && name.len() == 4
    };
    let shared = case::read_shared(&folder().join("shared.txt"));
    let of = |trees: Vec<&Tree>| trees.into_iter().flat_map(|tree| tree.keys().cloned()).collect::<Vec<_>>();
    let mut names = read("cases", |file, text| case::read_cases(file, text, &shared).iter().flat_map(|case| of(case.trees())).collect());
    names.extend(read("sources", |file, text| case::read_sources(file, text).iter().flat_map(|source| of(vec![&source.files])).collect()));
    names.retain(|name| name.split('/').any(is_device));
    assert_eq!(names, [""; 0], "another name is the same on every system");
}

/// Every rule has a case in `rules.txt`, and the recorded answer changes when a program loses the rule.
#[test]
fn golden_rules_have_cases() {
    let shared = case::read_shared(&folder().join("shared.txt"));
    let cases = read("cases", |file, text| case::read_cases(file, text, &shared));
    let mut covered = BTreeSet::new();
    for case in cases.iter().filter(|case| case.file == "rules.txt") {
        let name = format!("goodfence-{}", case.title);
        let answer = &case.runs[0].answer;
        assert!(without_rule(answer, &name) != *answer, "the case `{}` does not need its rule", case.title);
        covered.insert(name);
    }
    assert!(covered.len() >= 47, "a case of rules.txt is gone");
    let answers = cases.iter().flat_map(|case| &case.runs).flat_map(|run| &run.answer);
    let reported: BTreeSet<&str> = answers.filter_map(|line| rule(line)).collect();
    // A decided notice has `*` in place of a rule.
    let missing: Vec<_> = reported.into_iter().filter(|name| *name != "*" && !covered.contains(*name)).collect();
    assert!(missing.is_empty(), "rules without a case in rules.txt: {missing:?}");
}

#[test]
fn golden_sources() {
    let _turn = TURN.lock();
    let start = Instant::now();
    let engine = engine();
    let mut sources = read("sources", case::read_sources);
    sources.retain(|source| selected(&source.file, &source.title, &source.run) && storable(std::env::consts::OS, &[&source.files]));
    let scratch = Scratch::new("sources");
    let prepared = repo::prepare(&scratch.0.join("prepared"));
    let outcomes = for_each(&scratch, &sources, |source, folder| {
        let built = Built::copy(&prepared, &source.files, folder);
        vec![ask(&source.file, &source.title, &source.run, &built, &engine)]
    });
    report("sources", start, &outcomes);
}
