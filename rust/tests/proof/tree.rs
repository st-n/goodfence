//! Trees that are in the Git objects alone. No system has to store their names, so the cases that Windows or macOS
//! leave out are asked here, on every system.

use crate::bytes::{self, Printed};
use crate::case::{Case, Commit, Entry, Mark, Place, Run, Source, Tree};
use crate::corpus::{self, Body, Item, Workshop};
use crate::rename::Names;
use crate::verdict::Verdict;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// A repository whose commits have these files, the last one on the branch `topic`. Nothing lies on the disk.
fn committed(title: &str, trees: Vec<Tree>, args: &str) -> Item {
    let count = trees.len();
    let commit = |(i, tree)| Commit {
        parents: (i > 0).then_some(i).into_iter().collect(),
        refs: vec![if i + 1 == count { "topic".into() } else { format!("base-{}", i + 1) }],
        tree,
    };
    let run = Run {
        args: args.split(' ').map(str::to_owned).collect(),
        label: "same".into(),
        mark: Mark::Same,
        decided: false,
        answer: Vec::new(),
        line: 0,
    };
    Item {
        folder: "made",
        file: "made".into(),
        body: Body::Case(Box::new(Case {
            file: "made".into(),
            title: title.into(),
            sha256: false,
            place: Place::Usual,
            commits: trees.into_iter().enumerate().map(commit).collect(),
            head: "topic".into(),
            symbolic: Vec::new(),
            index: None,
            worktree: Tree::new(),
            config: Vec::new(),
            inside_git: Tree::new(),
            outside: Tree::new(),
            runs: vec![run],
        })),
    }
}

/// Names that Windows or macOS refuse or take for one another, and links.
fn is_odd(tree: &Tree) -> bool {
    let odd = |c: char| c < ' ' || r#"<>:"|?*\"#.contains(c);
    let refused = |part: &str| part.contains(odd) || part.ends_with('.') || part.ends_with(' ');
    let small: BTreeSet<String> = tree.keys().map(|name| name.to_lowercase()).collect();
    small.len() < tree.len() || tree.iter().any(|(name, entry)| entry.mode == "120000" || name.split('/').any(refused))
}

/// The same question without files on the disk. `None` if the question is about the files on the disk.
fn off_disk(item: &Item) -> Option<Item> {
    match &item.body {
        Body::Source(Source { files, title, run, .. }) => {
            let mut made = committed(title, vec![files.clone()], "facts --jsonl --tree HEAD");
            if let Body::Case(case) = &mut made.body {
                let args = case.runs[0].args.clone();
                case.runs[0] = Run { args, ..Names::default().run(run) };
            }
            Some(Item { file: item.file.clone(), ..made })
        }
        Body::Case(case) => {
            if case.place == Place::Nowhere {
                return None;
            }
            let mut made = Names::default().apply(item);
            if let Body::Case(case) = &mut made.body {
                case.worktree = Tree::new();
                case.runs.retain(|run| run.args[0] == "check" && run.args.iter().any(|arg| arg == "--ci"));
            }
            (!made.runs().is_empty()).then_some(made)
        }
    }
}

fn ask(items: &[Item], judge: impl Fn(&Item, Vec<Vec<String>>, &mut Verdict) + Sync + Send) -> Verdict {
    let (workshop, engine) = (Workshop::new("tree"), corpus::engine());
    let one = |item: &Item| {
        let mut verdict = Verdict::default();
        judge(item, workshop.ask(&engine, item), &mut verdict);
        verdict
    };
    corpus::each(items, one).into_iter().collect()
}

/// `windows` in the last line of `list.txt`: so many cases Windows leaves out. The number for macOS is part of it.
fn left_out() -> usize {
    let list = std::fs::read_to_string(corpus::folder().join("list.txt")).expect("the list");
    let row = |start: &str| -> Vec<&str> {
        let line = list.lines().find(|line| line.starts_with(start)).expect("a row");
        line.split_whitespace().collect()
    };
    let column = row("file ").iter().position(|name| *name == "windows").expect("a column");
    row("total ")[column].parse().expect("a number")
}

#[test]
fn tree_of_git_objects_gets_the_recorded_answer() {
    let mut items = corpus::items("");
    items.retain(|item| match &item.body {
        Body::Case(case) => case.trees().into_iter().any(is_odd),
        Body::Source(source) => is_odd(&source.files),
    });
    assert_eq!(items.len(), left_out(), "these are not the cases that Windows leaves out");
    let made: Vec<Option<Item>> = items.iter().map(off_disk).collect();
    let on_disk = items.iter().zip(&made).filter(|(_, made)| made.is_none());
    let on_disk: Vec<String> = on_disk.map(|(item, _)| item.place()).collect();
    println!("{} of {} cases ask about files on the disk, only Linux answers them: {on_disk:#?}", on_disk.len(), items.len());
    let made: Vec<Item> = made.into_iter().flatten().collect();
    ask(&made, |item, got, verdict| {
        for (run, got) in item.runs().iter().zip(got) {
            match run.mark {
                Mark::Dropped => {}
                _ if got == run.answer => verdict.good(),
                Mark::Same => verdict.red(format!("{}: another answer without the files on the disk", item.place())),
                _ => verdict.open(format!("{}: {}", item.place(), run.label)),
            }
        }
    })
    .settle("tree of Git objects");
}

/// An import that v0.18.0 found: the file, the place in it, and the file that it leads to.
struct Edge {
    file: String,
    site: String,
    target: String,
}

/// The target and the place of `a at b.h at 2 0 cpp-include`. The place is the first one that begins with two numbers.
fn place_of(edge: &str) -> Option<(&str, &str)> {
    let is_number = |word: Option<&str>| word.is_some_and(|word| word.parse::<u32>().is_ok());
    let is_place = |at: &str| {
        let mut words = at.split(' ');
        is_number(words.next()) && is_number(words.next())
    };
    let mut places = edge.match_indices(" at ").map(|(i, sign)| (&edge[..i], &edge[i + sign.len()..]));
    places.find(|(_, at)| is_place(at))
}

/// The recorded imports of a source. The answers write a name as it is, or as JSON if it has odd characters.
fn edges(run: &Run) -> Vec<Edge> {
    let name = |text: &str| serde_json::from_str(text).unwrap_or_else(|_| text.to_owned());
    let mut file = String::new();
    let mut edges = Vec::new();
    for line in &run.answer {
        if let Some(rest) = line.strip_prefix("file ") {
            // Six words stand behind the name: `cpp production lines 1 tokens 0`.
            file = name(rest.rsplitn(7, ' ').last().expect("a name"));
        } else if let Some((_, rest)) = line.strip_prefix("  edge ").and_then(|rest| rest.split_once(' ')) {
            let Some((target, at)) = rest.strip_prefix("path ").and_then(place_of) else { continue };
            let site = at.split(' ').take(2).collect::<Vec<_>>().join(" ");
            edges.push(Edge { file: file.clone(), site, target: name(target) });
        }
    }
    edges
}

fn with_schema(files: &Tree, schema: u8) -> Tree {
    let mut files = files.clone();
    let config = files.get_mut(".goodfence/config.toml").expect("a policy");
    config.data = String::from_utf8_lossy(&config.data).replace("schema = 2", &format!("schema = {schema}")).into_bytes();
    if schema == 1 {
        let data = b"schema = 1\ndetector = \"goodfence/2\"\n".to_vec();
        files.insert(".goodfence/baseline.toml".into(), Entry { mode: "100644", data });
    }
    files
}

fn policy_of(files: &Tree) -> Tree {
    files.iter().filter(|(path, _)| path.starts_with(".goodfence/")).map(|(path, entry)| (path.clone(), entry.clone())).collect()
}

/// Files with imports whose target v0.18.0 found.
struct Owned {
    files: Tree,
    edges: Vec<Edge>,
    place: String,
    /// The program already reads these imports as recorded.
    solved: bool,
}

/// Some for each language. Fails if a language has none.
fn with_owners() -> Vec<Owned> {
    const PER_LANGUAGE: usize = 12;
    let mut picked: Vec<Owned> = Vec::new();
    for item in corpus::items("-imports.txt") {
        let Body::Source(source) = &item.body else { continue };
        let edges = edges(&source.run);
        if !edges.is_empty() && picked.iter().filter(|one| one.place.starts_with(&item.file)).count() < PER_LANGUAGE {
            let solved = source.run.mark == Mark::Same;
            picked.push(Owned { files: source.files.clone(), edges, place: item.place(), solved });
        }
    }
    let has_none = |lang: &String| !picked.iter().any(|one| one.place.starts_with(&format!("{lang}-imports.txt")));
    let without: Vec<String> = corpus::languages().into_iter().filter(has_none).collect();
    assert!(without.is_empty(), "NOT READY: no import with an owner in {without:?}");
    picked
}

const CHECK: &str = "check --ci --target base-1 --json --as-of 2026-12-23";

/// The program did not judge the tree, because it does not read this policy.
fn refusal(answer: &[String]) -> Option<&String> {
    answer.iter().find(|line| line.starts_with("exit 2") || line.contains(" goodfence-baseline-invalid "))
}

/// How many of the imports a report does not forbid. The policy of schema 1 names each import with its target. The one
/// of schema 2 counts the places of a language and names the files with their numbers.
fn lost(edges: &[Edge], report: &Value) -> usize {
    let mut named = BTreeSet::new();
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let rows = report["findings"].as_array().into_iter().flatten();
    for row in rows.filter(|row| row["rule"] == "goodfence-layer-forbidden" && row["severity"] == "HARD FAIL") {
        let [symbol, detail] = ["symbol", "detail"].map(|key| row[key].as_str().unwrap_or_default());
        if let Ok([_, _, file, _, target]) = serde_json::from_str::<[String; 5]>(symbol) {
            named.insert((file, target));
        }
        let files = detail.split_once("; more than on the target: ").map_or("", |(_, files)| files);
        for (file, count) in files.split(", ").filter_map(|one| one.rsplit_once(" +")) {
            *counts.entry(file.to_owned()).or_default() += count.parse::<usize>().unwrap_or(0);
        }
    }
    let sites = |file: &str| edges.iter().filter(|edge| edge.file == file).map(|edge| &edge.site).collect::<BTreeSet<_>>().len();
    let is_counted = |file: &String| counts.get(file).is_some_and(|count| *count >= sites(file));
    edges.iter().filter(|edge| !is_counted(&edge.file) && !named.contains(&(edge.file.clone(), edge.target.clone()))).count()
}

/// Everything in a tree is new against a tree that has only the policy.
fn new_against_nothing(place: &str, Owned { edges, solved, .. }: &Owned, got: &Printed, verdict: &mut Verdict) {
    let report: Value = serde_json::from_str(&got.out).unwrap_or_default();
    let is_refused = report["findings"].as_array().is_none_or(|rows| rows.iter().any(|row| row["rule"] == "goodfence-baseline-invalid"));
    if is_refused || got.code == Some(2) {
        return verdict.open(format!("{place}: exit {:?} {}", got.code, got.err.lines().next().unwrap_or("")));
    }
    match lost(edges, &report) {
        0 if got.code == Some(1) => verdict.good(),
        lost if *solved => verdict.red(format!("{place}: {lost} of {} forbidden imports pass", edges.len())),
        lost => verdict.open(format!("{place}: {lost} of {} imports pass, and the recorded answer is open", edges.len())),
    }
}

/// Files that nobody can read and that the target already has. The change did not bring them, so they do not block, and
/// they are told each time, so nobody takes them for checked. By the title of the case, with the whole answer.
const TOLD: [(&str, &[&str]); 2] = [
    ("bad operand in required unselected bridge", &[
        r#"WARN goodfence-layer-input-integrity vendor/bridge:1 "[\"all\",\"cpp\",\"vendor/bridge\",\"invalid-operand\"]""#,
    ]),
    ("errors scoped after closure even when broken seed was visited first, text 2", &[
        r#"WARN goodfence-layer-input-integrity a/bad.h:1 "[\"all\",\"cpp\",\"a/bad.h\",\"cpp-unterminated-comment\"]""#,
    ]),
];

/// The line for imports against a rule that the target already has: one for each kind and language, with their number if
/// there are several.
fn old_import(line: &str) -> Option<(&str, &str)> {
    let (kind, rest) = line.strip_prefix("WARN goodfence-layer-")?.split_once(' ')?;
    let (_, lang) = rest.split_once(" layer imports ")?;
    let lang = lang.split_once(" +").filter(|(_, more)| more.parse::<u64>().is_ok()).map_or(lang, |(lang, _)| lang);
    (["forbidden", "unresolved"].contains(&kind) && !lang.contains(' ')).then_some((kind, lang))
}

/// Nothing in a tree is new against itself. Each of these trees has an import that its rule finds. The change did not
/// bring it, so it blocks nothing, but silence would say that there is none.
fn nothing_against_itself(place: &str, answer: &[String], verdict: &mut Verdict) {
    let title = place.split_once(' ').map_or(place, |(_, title)| title);
    let told = TOLD.iter().find(|(name, _)| *name == title).map_or(&[][..], |(_, lines)| *lines);
    let wanted = [&["exit 0"], told].concat();
    let (old, rest): (Vec<&str>, Vec<&str>) = answer.iter().map(String::as_str).partition(|line| old_import(line).is_some());
    let kinds: BTreeSet<_> = old.iter().filter_map(|line| old_import(line)).collect();
    match refusal(answer) {
        Some(why) => verdict.open(format!("{place}: {why}")),
        None if rest == wanted && !old.is_empty() && kinds.len() == old.len() => verdict.good(),
        None => verdict.red(format!("{place}: {} without a change, not the old imports and {}", answer.join(", "), wanted.join(", "))),
    }
}

#[test]
fn tree_against_the_empty_tree_has_every_finding() {
    let picked = with_owners();
    let both = picked.iter().enumerate().flat_map(|(i, one)| [(i, 1, one), (i, 2, one)]);
    let made: Vec<Item> = both.map(|(i, schema, one)| {
        let files = with_schema(&one.files, schema);
        committed(&format!("{i} schema {schema}"), vec![policy_of(&files), files], CHECK)
    }).collect();
    let (workshop, engine) = (Workshop::new("tree-empty"), corpus::engine());
    let args: Vec<&str> = CHECK.split(' ').collect();
    let judged = corpus::each(&made, |item| {
        let (i, schema) = item.title().split_once(' ').expect("a number and a schema");
        let one = &picked[i.parse::<usize>().expect("a number")];
        let mut verdict = Verdict::default();
        let got = workshop.with(item, |built| bytes::call(&engine, built, &args));
        new_against_nothing(&format!("{}, {schema}", one.place), one, &got, &mut verdict);
        verdict
    });
    judged.into_iter().collect::<Verdict>().settle("tree against the empty tree");
}

/// Only the policy without stored debt promises this.
#[test]
fn tree_against_itself_has_no_finding() {
    let picked = with_owners();
    let made: Vec<Item> = picked.iter().map(|one| {
        let files = with_schema(&one.files, 2);
        committed(&one.place, vec![files.clone(), files], CHECK)
    }).collect();
    ask(&made, |item, got, verdict| nothing_against_itself(item.title(), &got[0], verdict)).settle("tree against itself");
}

/// A program that finds nothing, one that blocks everything and one that refuses are all noticed.
#[test]
fn tree_notices_silence_noise_and_refusals() {
    let answer = |lines: &[&str]| lines.iter().map(|line| (*line).to_owned()).collect::<Vec<_>>();
    let rests = |place: &str, got: &[&str]| {
        let mut verdict = Verdict::default();
        nothing_against_itself(place, &answer(got), &mut verdict);
        verdict.is_proven()
    };
    let refused = "exit 2 (not supported)";
    let old = "WARN goodfence-layer-forbidden a.ts:1 layer imports jsts";
    let several = format!("{old} +2");
    assert!(rests("a", &["exit 0", old]) && rests("a", &["exit 0", &several]));
    let blocks = old.replace("WARN", "HARD FAIL");
    for wrong in [&["exit 0"][..], &["exit 1", &blocks], &["exit 0", &blocks], &["exit 0", old, old], &["exit 0", old, &several], &["exit 0", &format!("{old} +x")], &["exit 0", old, TOLD[0].1[0]], &[refused]] {
        assert!(!rests("a", wrong), "{wrong:?}");
    }
    let place = format!("cpp-imports.txt:44 {}", TOLD[0].0);
    assert!(rests(&place, &["exit 0", old, TOLD[0].1[0]]));
    for wrong in [&["exit 0", old][..], &["exit 0", TOLD[0].1[0]], &["exit 0", old, TOLD[1].1[0]], &["exit 0", old, TOLD[0].1[0], TOLD[0].1[0]], &["exit 1", old, TOLD[0].1[0]]] {
        assert!(!rests(&place, wrong), "{wrong:?}");
    }
}

/// Two imports in `odd name.h`, at one place each, and one in `b.h`.
#[test]
fn tree_notices_each_import_that_passes() {
    let lines = [
        "file odd name.h cpp production lines 2 tokens 0",
        "  edge all path b.h at 1 0 cpp-include primary owner 'b.h'",
        "  edge all path a at b.h at 2 0 cpp-include primary owner 'a at b.h'",
        "file b.h cpp production lines 1 tokens 0",
        "  edge all path odd name.h at 1 0 cpp-include primary owner 'odd name.h'",
        "  edge all unresolved x at 2 0 cpp-include quoted header miss",
    ];
    let answer = lines.map(str::to_owned).to_vec();
    let run = Run { args: Vec::new(), label: String::new(), mark: Mark::Same, decided: false, answer, line: 0 };
    let row = |rule: &str, symbol: String, detail: &str| {
        serde_json::json!({"severity": "HARD FAIL", "rule": format!("goodfence-{rule}"), "symbol": symbol, "detail": detail})
    };
    let owned = Owned { files: Tree::new(), edges: edges(&run), place: "a".into(), solved: true };
    let finds = |code, rows: &[Value]| {
        let out = serde_json::json!({"findings": rows}).to_string();
        let mut verdict = Verdict::default();
        new_against_nothing("a", &owned, &Printed { code: Some(code), out, err: String::new() }, &mut verdict);
        verdict.is_proven()
    };
    let import = |file: &str, target: &str| {
        row("layer-forbidden", serde_json::json!(["all", "cpp", file, "path", target]).to_string(), "")
    };
    let each = [import("odd name.h", "b.h"), import("odd name.h", "a at b.h"), import("b.h", "odd name.h")];
    let counted = |files: &str| row("layer-forbidden", "layer imports cpp".into(), &format!("x; more than on the target: {files}"));
    assert!(finds(1, &each) && finds(1, &[counted("odd name.h +2, b.h +1")]));
    assert!(!finds(0, &each), "it finds them and passes");
    for wrong in ["odd name.h +1, b.h +1", "odd name.h +2", "name.h +2, b.h +1", ""] {
        assert!(!finds(1, &[counted(wrong)]), "{wrong:?}");
    }
    let invalid = row("baseline-invalid", String::new(), "");
    for wrong in [vec![], each[1..].to_vec(), vec![row("layer-unresolved", "x".into(), "")], [&each[..], &[invalid]].concat()] {
        assert!(!finds(1, &wrong), "{wrong:?}");
    }
    assert!(!finds(2, &each), "a refusal");
}
