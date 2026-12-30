//! Recorded cases under other names. A program that only knows the recorded names gives another answer there.
//!
//! The folder `PROOF_SEALED` holds the seed of the names and the answers of v0.18.0 to the renamed cases. Nobody who
//! builds the program sees it, so a failure names only the recorded case. With `PROOF_REFERENCE`, the command of
//! v0.18.0, the answers are recorded.

use crate::case::{Mark, Run};
use crate::corpus::{self, Item, Workshop};
use crate::rename::{self, Names};
use crate::verdict::{self, Verdict};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// The renamed answers of one recorded case.
struct Sealed {
    /// The recorded case that it was made from.
    origin: String,
    /// Words that v0.18.0 itself takes for more than a name.
    kept: BTreeSet<String>,
    answers: Vec<Vec<String>>,
}

fn origin(item: &Item) -> String {
    let mut all = Sha256::new();
    let mut add = |bytes: &[u8]| {
        all.update((bytes.len() as u64).to_be_bytes());
        all.update(bytes);
    };
    for (path, entry) in item.trees().into_iter().flatten() {
        add(path.as_bytes());
        add(&entry.data);
    }
    let lines = item.runs().iter().flat_map(|run| run.args.iter().chain(&run.answer));
    lines.for_each(|line| add(line.as_bytes()));
    all.finalize().iter().take(8).map(|byte| format!("{byte:02x}")).collect()
}

/// Digests of the content change with the names.
fn without_digests(line: &str) -> String {
    let is_hex = |word: &str| word.len() >= 8 && word.bytes().all(|b| b.is_ascii_hexdigit());
    let is_digest = |word: &&str| is_hex(word) && word.bytes().any(|b| b.is_ascii_digit());
    let digests: Vec<&str> = line.split(|c: char| !c.is_ascii_alphanumeric()).filter(is_digest).collect();
    digests.into_iter().fold(line.to_owned(), |line, digest| line.replace(digest, "#"))
}

/// The recorded answer under the new names. `facts` keeps its order, findings are sorted.
fn translated(names: &Names, run: &Run) -> Vec<String> {
    let mut answer: Vec<String> = run.answer.iter().map(|line| names.text(line)).collect();
    if run.args[0] != "facts" {
        let severities = ["HARD FAIL ", "WARN ", "NOTICE ", "error ", "warning ", "note "];
        let head = answer.iter().take_while(|line| !severities.iter().any(|name| line.starts_with(name))).count();
        answer[head..].sort();
    }
    answer
}

/// In a decided answer, `NOTICE * file symbol` leaves the rule and the line open.
fn is_answer(wanted: &[String], got: &[String]) -> bool {
    let fits = |wanted: &String, got: &String| {
        let Some(open) = wanted.strip_prefix("NOTICE * ") else { return wanted == got };
        let rest = got.strip_prefix("NOTICE ").and_then(|rest| rest.split_once(' ')).map(|(_, rest)| rest);
        let place = rest.and_then(|rest| rest.split_once(' '));
        let place = place.and_then(|(place, symbol)| Some((place.rsplit_once(':')?.0, symbol)));
        place.is_some_and(|(file, symbol)| open == format!("{file} {symbol}"))
    };
    wanted.len() == got.len() && wanted.iter().zip(got).all(|(wanted, got)| fits(wanted, got))
}

/// The largest part of `names` that `is_fine` accepts.
fn accepted(names: &Names, is_fine: &mut dyn FnMut(&Names) -> bool) -> Names {
    if names.0.is_empty() || is_fine(names) {
        return names.clone();
    }
    if names.0.len() == 1 {
        return Names::default();
    }
    let first: BTreeSet<String> = names.0.keys().take(names.0.len() / 2).cloned().collect();
    let second: BTreeSet<String> = names.0.keys().filter(|word| !first.contains(*word)).cloned().collect();
    let (first, second) = (accepted(&names.without(&second), is_fine), accepted(&names.without(&first), is_fine));
    let both = Names(first.0.iter().chain(&second.0).map(|(a, b)| (a.clone(), b.clone())).collect());
    if is_fine(&both) { both } else { first }
}

/// Asks v0.18.0 about the renamed case. Its answer has to be the recorded one under the new names, else a word was
/// more than a name and stays. `None`: it does not even know the recorded case.
fn seal(seed: &str, item: &Item, ask: &dyn Fn(&Item) -> Vec<Vec<String>>) -> Option<Sealed> {
    let all = rename::names(seed, item);
    let mut found = None;
    let mut is_fine = |names: &Names| {
        let got = ask(&names.apply(item));
        let plain = |answer: &[String]| answer.iter().map(|line| without_digests(line)).collect::<Vec<_>>();
        let as_before = |(run, got): (&Run, &Vec<String>)| run.decided || plain(&translated(names, run)) == plain(got);
        let fine = item.runs().iter().zip(&got).all(as_before);
        if fine {
            // A decision has replaced the answer of v0.18.0, so it is translated and not asked.
            let answer = |(run, got): (&Run, Vec<String>)| if run.decided { translated(names, run) } else { got };
            found = Some(item.runs().iter().zip(got).map(answer).collect());
        }
        fine
    };
    let names = accepted(&all, &mut is_fine);
    if names.0.is_empty() && !is_fine(&names) {
        return None;
    }
    let kept = all.0.keys().filter(|word| !names.0.contains_key(*word)).cloned().collect();
    Some(Sealed { origin: origin(item), kept, answers: found? })
}

/// Why the sealed answers cannot judge this case. Then nothing is known about it.
fn unfit(item: &Item, row: Option<&Sealed>) -> Option<&'static str> {
    match row {
        None => Some("no sealed answer"),
        Some(row) if row.origin != origin(item) => Some("the recorded case changed after the answers were sealed"),
        Some(row) if row.answers.len() != item.runs().len() => Some("not one sealed answer for each command"),
        Some(_) => None,
    }
}

fn row((file, title): &(String, String), sealed: &Sealed) -> Value {
    json!({"file": file, "title": title, "origin": sealed.origin, "kept": sealed.kept, "answers": sealed.answers})
}

/// At most one case in five may keep all its names.
const MOST_FIXED: usize = 5;

/// By [`Item::key`].
type Answers = BTreeMap<(String, String), Sealed>;

fn read(folder: &Path) -> Answers {
    let text = std::fs::read_to_string(folder.join("answers.jsonl")).expect("the sealed answers");
    let row = |line: &str| {
        let mut row: Value = serde_json::from_str(line).expect("a sealed answer");
        let mut take = |key: &str| row[key].take();
        let text = |value: Value| value.as_str().expect("a text").to_owned();
        let sealed = Sealed {
            origin: text(take("origin")),
            kept: serde_json::from_value(take("kept")).expect("words"),
            answers: serde_json::from_value(take("answers")).expect("answers"),
        };
        ((text(take("file")), text(take("title"))), sealed)
    };
    let all: Answers = text.lines().map(row).collect();
    assert_eq!(all.len(), text.lines().count(), "NOT READY: a case is sealed twice");
    all
}

/// `PROOF_EXPLAIN=1` shows the lines that differ, for whoever keeps the sealed answers and has to tell a builder what to
/// repair.
fn explained(wanted: &[String], got: &[String]) -> String {
    if std::env::var_os("PROOF_EXPLAIN").is_none() {
        return String::new();
    }
    let lines = |of: &[String], other: &[String], sign: char| -> String {
        of.iter().filter(|line| !other.contains(line)).map(|line| format!("\n      {sign} {line}")).collect()
    };
    lines(wanted, got, '-') + &lines(got, wanted, '+')
}

/// What a program says about the renamed cases. `ask` gives its answers to the commands of a case.
fn judge(seed: &str, items: &[Item], sealed: &Answers, ask: impl Fn(&Item) -> Vec<Vec<String>> + Sync + Send) -> Verdict {
    let one = |item: &Item| {
        let mut verdict = Verdict::default();
        let place = item.place();
        let row = sealed.get(&item.key());
        if let Some(why) = unfit(item, row) {
            verdict.open(format!("{place}: {why}"));
            return verdict;
        }
        let row = row.expect("a fitting row");
        let renamed = rename::names(seed, item).without(&row.kept).apply(item);
        let mut recorded = None;
        for (i, ((run, wanted), got)) in item.runs().iter().zip(&row.answers).zip(ask(&renamed)).enumerate() {
            // The label may be older than the program, so the program is asked whether it knows the recorded case.
            let mut now = || is_answer(&run.answer, &recorded.get_or_insert_with(|| ask(item))[i]);
            let mut knows = || run.mark == Mark::Same || now();
            match run.mark {
                Mark::Dropped => {}
                _ if is_answer(wanted, &got) => verdict.good(),
                // Says neither the names nor the answer, because builders read the output of a test.
                _ if knows() => verdict.red(format!("{place}: another answer under other names{}", explained(wanted, &got))),
                _ => verdict.open(format!("{place}: {}", run.label)),
            }
        }
        verdict
    };
    let mut verdict: Verdict = corpus::each(items, one).into_iter().collect();
    let asked: BTreeSet<_> = items.iter().map(Item::key).collect();
    let left = sealed.keys().filter(|key| !asked.contains(*key)).count();
    if left > 0 {
        verdict.open(format!("{left} sealed cases were not asked: they are gone or were not selected"));
    }
    let is_fixed = |item: &&Item| sealed.get(&item.key()).is_some_and(|row| rename::names(seed, item).without(&row.kept).0.is_empty());
    let fixed = items.iter().filter(is_fixed).count();
    println!("holdout: {fixed} of {} cases have no name that can change", items.len());
    if fixed * MOST_FIXED > items.len() {
        verdict.open(format!("{fixed} of {} cases have their recorded names, so learned answers pass", items.len()));
    }
    verdict
}

/// How many answers have each mark, in the letters of `list.txt`.
fn marks(items: &[Item]) -> String {
    let of = |mark: Mark| items.iter().flat_map(Item::runs).filter(|run| run.mark == mark).count();
    Mark::ALL.iter().map(|mark| format!("{}{} ", of(*mark), mark.letter())).collect()
}

/// A part of the cases, for a first look. It is never a proof, because sealed cases are left.
fn selected() -> Vec<Item> {
    let every = std::env::var("PROOF_EVERY").map_or(1, |n| n.parse().expect("PROOF_EVERY is a number"));
    let items = corpus::items(&std::env::var("PROOF_ONLY").unwrap_or_default());
    items.into_iter().step_by(every).collect()
}

/// Seals the selected cases that have no fitting answer. Without `answers.jsonl` these are all.
fn record(folder: &Path, seed: &str, items: &[Item], reference: &str) -> ! {
    let reference: Vec<String> = reference.split_whitespace().map(str::to_owned).collect();
    let workshop = Workshop::new("sealing");
    let path = folder.join("answers.jsonl");
    let mut all = if path.exists() { read(folder) } else { Answers::new() };
    let known: BTreeSet<_> = corpus::items("").iter().map(Item::key).collect();
    all.retain(|key, _| known.contains(key));
    let missing: Vec<&Item> = items.iter().filter(|item| unfit(item, all.get(&item.key())).is_some()).collect();
    let rows = corpus::each(&missing, |item| {
        Some((item.key(), seal(seed, item, &|renamed| workshop.ask(&reference, renamed))?))
    });
    let sealed = rows.iter().flatten().count();
    println!("sealed {sealed} of {} missing answers for {} cases, {}", missing.len(), items.len(), marks(items));
    all.extend(rows.into_iter().flatten());
    let lines: String = all.iter().map(|(key, sealed)| row(key, sealed).to_string() + "\n").collect();
    std::fs::write(path, lines).expect("write the answers");
    verdict::only_recorded("the sealed answers are");
}

#[test]
#[ignore = "reproducer: PROOF_SEALED=<folder with the sealed answers> cargo test --test proof -- --ignored holdout"]
fn holdout() {
    let folder = std::env::var_os("PROOF_SEALED").expect("NOT READY: PROOF_SEALED names the folder with the sealed answers");
    let folder = PathBuf::from(folder);
    let seed = std::fs::read_to_string(folder.join("seed")).expect("the seed");
    let items = selected();
    if let Ok(reference) = std::env::var("PROOF_REFERENCE") {
        record(&folder, seed.trim(), &items, &reference);
    }
    let (workshop, engine) = (Workshop::new("holdout"), corpus::engine());
    judge(seed.trim(), &items, &read(&folder), |asked| workshop.ask(&engine, asked)).settle("holdout");
}

/// A program that learned the recorded answers fails each case whose answer has a name in it, and one that reads the
/// files passes.
#[test]
fn holdout_notices_learned_answers() {
    let seed = "an open seed";
    let items = corpus::items("test-integrity.txt");
    let workshop = Workshop::new("learned");
    let engine = corpus::engine();
    let is_held = |item: &Item| item.runs().iter().all(|run| run.mark == Mark::Same && !run.decided);
    let items: Vec<Item> = items.into_iter().filter(is_held).collect();
    // The program stands for v0.18.0 here: it gives the recorded answers of these cases.
    let sealed = corpus::each(&items, |item| {
        Some((item.key(), seal(seed, item, &|renamed| workshop.ask(&engine, renamed))?))
    });
    let mut sealed: Answers = sealed.into_iter().flatten().collect();
    let reads = judge(seed, &items, &sealed, |asked| workshop.ask(&engine, asked));
    assert!(reads.is_proven(), "a program that reads the files fails: {:?} {:?}", reads.red, reads.open);
    let recorded = |item: &Item| item.runs().iter().map(|run| run.answer.clone()).collect::<Vec<_>>();
    let learned = judge(seed, &items, &sealed, recorded);
    let nameless = items.iter().flat_map(|item| {
        item.runs().iter().zip(&sealed[&item.key()].answers).filter(|(run, sealed)| run.answer == **sealed)
    });
    assert_eq!(learned.good, nameless.count(), "only an answer without a name in it can be learned");
    assert!(learned.red.len() >= 5, "learned answers fail {} cases", learned.red.len());

    // The proof itself lacks something. The program is right each time, so only the lack can be noticed.
    let is_open = |items: &[Item], sealed: &Answers| {
        let verdict = judge(seed, items, sealed, |asked| workshop.ask(&engine, asked));
        verdict.red.is_empty() && !verdict.is_proven()
    };
    assert!(is_open(&[], &Answers::new()), "no case at all");
    assert!(is_open(&items[1..], &sealed), "a case is gone and its answer is still there");
    assert!(seal(seed, &items[0], &|item| vec![Vec::new(); item.runs().len()]).is_none(), "a broken program seals nothing");
    let key = items.iter().find(|item| item.runs().len() > 1).expect("a case with two commands").key();
    let row = sealed.get_mut(&key).expect("its answers");
    let last = row.answers.pop().expect("an answer");
    assert!(is_open(&items, &sealed), "an answer is missing");
    sealed.get_mut(&key).expect("its answers").answers.push(last);
    let row = sealed.remove(&key).expect("its answers");
    assert!(is_open(&items, &sealed), "a row is missing");
    sealed.insert(key, row);
    for item in &items {
        let kept = rename::names(seed, item).0.into_keys().collect();
        let answers = item.runs().iter().map(|run| translated(&Names::default(), run)).collect();
        sealed.insert(item.key(), Sealed { origin: origin(item), kept, answers });
    }
    assert!(is_open(&items, &sealed), "every case keeps its names");
}
