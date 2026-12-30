//! Every byte that a program or a person reads. The golden answers are a set of findings, so a finding that is there
//! twice, another order or another text is invisible to them.
//!
//! `bytes.txt` holds what v0.18.0 prints about the cases of `bytes-cases.txt`.
//! `PROOF_REFERENCE=<its command> cargo test --test proof -- --ignored bytes` writes it. `bytes-decided.txt` holds what a ruling changed, each with its reason. A reviewer writes it, never the
//! builder of the output. Lines that stand together are one change; they are in the output exactly once, the exit code
//! is its first line, and an empty line ends a change:
//!
//! ```text
//! == lockfile-limit json
//! decided: version 3 of Cargo.lock is read too
//! -       "expected": "bounded Cargo.lock v4",
//! +       "expected": "bounded Cargo.lock v3/v4",
//! ```

use crate::case;
use crate::corpus::{self, Body, Item, Workshop};
use crate::repo::Built;
use crate::schema;
use crate::verdict::{self, Verdict};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

const CHECK: [&str; 6] = ["check", "--ci", "--target", "main", "--as-of", "2026-12-23"];
/// Each with the arguments behind `CHECK`. The last two are answers without a verdict.
const FORMS: [(&str, &[&str]); 4] = [
    ("json", &["--json"]),
    ("sarif", &["--format", "sarif"]),
    ("json-refused", &["--json", "--root", "no-such-folder"]),
    ("sarif-refused", &["--format", "sarif", "--root", "no-such-folder"]),
];

pub struct Printed {
    pub code: Option<i32>,
    pub out: String,
    pub err: String,
}

fn print(engine: &[String], built: &Built, args: &[&str]) -> Printed {
    call(engine, built, &[&CHECK, args].concat())
}

/// What a program prints about a repository, without what differs from run to run.
pub fn call(engine: &[String], built: &Built, args: &[&str]) -> Printed {
    let home = |rest: &str| built.top.join("home").join(rest).to_string_lossy().into_owned();
    let env = [
        ("HOME", home("")),
        ("XDG_CONFIG_HOME", home("config")),
        ("GOODFENCE_STATE_DIR", home("state")),
        ("GOODFENCE_NO_LOCAL_METRICS", "1".into()),
        ("GIT_CONFIG_NOSYSTEM", "1".into()),
        ("GIT_CONFIG_GLOBAL", home("none")),
    ];
    let env = env.into_iter().map(|(name, value)| (name.to_owned(), value)).collect();
    let engine: Vec<&str> = engine.iter().map(String::as_str).collect();
    let out = corpus::run(&engine, args, &built.top.join("repo"), env, b"");
    let text = |bytes: &[u8]| settled(&String::from_utf8_lossy(bytes), &built.top);
    Printed { code: out.exit_code, out: text(&out.stdout), err: text(&out.stderr) }
}

/// The text without what differs from run to run: the folder and the version of the program.
fn settled(text: &str, top: &Path) -> String {
    let version = format!("\"version\": \"{}\"", env!("CARGO_PKG_VERSION"));
    let text = text.replace(&*top.to_string_lossy(), "{T}");
    let own = "\"version\": \"<own>\"";
    text.replace(&version, own).replace("\"version\": \"0.18.0\"", own)
}

/// The output with the reviewed differences to v0.18.0 taken out.
fn reviewed(form: &str, out: &str) -> String {
    let mut lines: Vec<&str> = Vec::new();
    let mut inside: Option<usize> = None;
    let mut before = "";
    for line in out.lines() {
        let indent = line.len() - line.trim_start().len();
        // A rule in SARIF has a title and a level now.
        let is_new = ["\"shortDescription\": {", "\"defaultConfiguration\": {"].contains(&line.trim());
        if form.starts_with("sarif") && is_new {
            inside = Some(indent);
        }
        if inside.is_none() {
            lines.push(line);
        } else if inside == Some(indent) && line.trim_start().starts_with('}') {
            inside = None;
        }
    }
    let mut text = String::new();
    for line in lines {
        // The entry before the title ended with a comma.
        let is_last = line.trim_start().starts_with('}');
        text += before.strip_suffix(',').filter(|_| is_last).unwrap_or(before);
        text.push('\n');
        before = line;
    }
    text += before;
    // A refusal says why in the words of this program.
    if form.ends_with("-refused") {
        let why = |line: &str| {
            let (key, why) = line.split_once(": \"")?;
            (["\"error\"", "\"text\""].contains(&key.trim()) && why.len() > 9).then(|| format!("{key}: \"<why>\""))
        };
        text = text.lines().map(|line| why(line).unwrap_or_else(|| line.to_owned()) + "\n").collect();
    }
    text.trim().to_owned()
}

fn list() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/proof/bytes.txt")
}

/// Exit code and output by title and form.
type Outputs = BTreeMap<(String, String), (String, String)>;

/// The outputs of v0.18.0 after the decisions. In the file stands `== title`, then for each form `-- json exit 1` and
/// the lines of the output behind `| `.
fn recorded() -> Outputs {
    let mut all = Outputs::new();
    let (mut title, mut key) = (String::new(), None);
    for line in std::fs::read_to_string(list()).unwrap_or_default().lines() {
        if let Some(text) = line.strip_prefix("== ") {
            title = text.to_owned();
        } else if let Some((form, code)) = line.strip_prefix("-- ").and_then(|line| line.split_once(' ')) {
            key = Some((title.clone(), form.to_owned()));
            all.insert((title.clone(), form.to_owned()), (code.to_owned(), String::new()));
        } else if let (Some(text), Some(key)) = (line.strip_prefix("| "), &key) {
            let out = &mut all.get_mut(key).expect("a form").1;
            *out += text;
            out.push('\n');
        }
    }
    let text = std::fs::read_to_string(list().with_file_name("bytes-decided.txt")).unwrap_or_default();
    for (key, changes) in decisions(&text) {
        let (title, form) = key.rsplit_once(' ').expect("a title and a form");
        let known = all.get_mut(&(title.to_owned(), form.to_owned()));
        let (code, out) = known.unwrap_or_else(|| panic!("bytes-decided.txt: `{key}` is not recorded"));
        let new = decided(&format!("{code}\n{out}"), &changes).unwrap_or_else(|why| panic!("bytes-decided.txt: `{key}`: {why}"));
        let (new_code, new_out) = new.split_once('\n').expect("an exit code");
        (*code, *out) = (new_code.to_owned(), new_out.to_owned());
    }
    all
}

/// The changes of a decision: lines that stand together, and what takes their place.
type Changes = Vec<(Vec<String>, Vec<String>)>;

/// The decisions by title and form.
fn decisions(text: &str) -> BTreeMap<String, Changes> {
    let mut all: BTreeMap<String, Changes> = BTreeMap::new();
    for block in text.split("\n== ").skip(1) {
        let mut lines = block.lines();
        let key = lines.next().expect("a title").to_owned();
        let has_reason = lines.next().and_then(|line| line.strip_prefix("decided: ")).is_some_and(|why| !why.trim().is_empty());
        assert!(has_reason, "bytes-decided.txt: `{key}` needs `decided: <reason>`");
        let lines: Vec<&str> = lines.collect();
        let mut changes = Changes::new();
        for change in lines.split(|line| line.is_empty()).filter(|change| !change.is_empty()) {
            let count = change.iter().take_while(|line| line.starts_with("- ")).count();
            let part = |lines: &[&str], sign: &str| -> Option<Vec<String>> {
                lines.iter().map(|line| line.strip_prefix(sign).map(str::to_owned)).collect()
            };
            let (old, new) = (part(&change[..count], "- "), part(&change[count..], "+ "));
            match (old.filter(|old| !old.is_empty()), new) {
                (Some(old), Some(new)) => changes.push((old, new)),
                _ => panic!("bytes-decided.txt: `{key}`: {change:?}"),
            }
        }
        assert!(!changes.is_empty(), "bytes-decided.txt: `{key}` changes nothing");
        assert!(all.insert(key.clone(), changes).is_none(), "bytes-decided.txt: `{key}` is there twice");
    }
    all
}

/// The recorded output after a decision. The error is a change whose lines v0.18.0 did not print exactly once.
fn decided(out: &str, changes: &Changes) -> Result<String, String> {
    let mut lines: Vec<String> = out.lines().map(str::to_owned).collect();
    for (old, new) in changes {
        let places: Vec<usize> = lines.windows(old.len()).enumerate().filter(|(_, part)| part == old).map(|(i, _)| i).collect();
        let [place] = places[..] else {
            return Err(format!("these lines are there {} times: {old:?}", places.len()));
        };
        lines.splice(place..place + old.len(), new.iter().cloned());
    }
    Ok(lines.into_iter().map(|line| line + "\n").collect())
}

/// One case for each rule that v0.18.0 has, all compared with the branch `main`. It reads no policy of version 2, so
/// these cases keep version 1 and stand beside its outputs.
fn items() -> Vec<Item> {
    let cases = case::read_cases("rules.txt", include_str!("bytes-cases.txt"), &Default::default());
    cases.into_iter().map(|case| Item { folder: "cases", file: "rules.txt".into(), body: Body::Case(Box::new(case)) }).collect()
}

fn forms(item: &Item) -> impl Iterator<Item = &'static (&'static str, &'static [&'static str])> {
    // One case shows what a refusal looks like.
    let refuses = item.title() == "bare-cr";
    FORMS.iter().filter(move |(form, _)| refuses || !form.ends_with("-refused"))
}

fn record(reference: &str) -> ! {
    let reference: Vec<String> = reference.split_whitespace().map(str::to_owned).collect();
    let workshop = Workshop::new("bytes-reference");
    let texts = corpus::each(&items(), |item| {
        workshop.with(item, |built| {
            let mut text = format!("== {}\n", item.title());
            for (form, args) in forms(item) {
                let Printed { code, out, .. } = print(&reference, built, args);
                text += &format!("-- {form} exit {}\n", code.expect("an exit code"));
                text.extend(out.lines().map(|line| format!("| {line}\n")));
            }
            text
        })
    });
    std::fs::write(list(), texts.concat()).expect("write the outputs");
    verdict::only_recorded("the outputs are");
}

/// What a comparison of lines does not see: their ends, empty ones around them, and the error output. A verdict has
/// nothing there, a refusal at most its reason.
fn noise(got: &Printed) -> Option<String> {
    let is_plain = got.out.is_empty() || got.out == format!("{}\n", got.out.trim()) && !got.out.contains('\r');
    let reasons = usize::from(got.code == Some(2));
    let more = got.err.lines().nth(reasons).map(|line| format!("the error output says {line:?}"));
    more.or_else(|| (!is_plain).then(|| "other line ends or empty lines".to_owned()))
}

/// A rule in SARIF whose level is not the one of its findings.
fn wrong_level(out: &str) -> Option<String> {
    let report: Value = serde_json::from_str(out).unwrap_or_default();
    let run = &report["runs"][0];
    let list = |rows: &Value| rows.as_array().cloned().unwrap_or_default();
    let found: Vec<_> = list(&run["results"]).iter().map(|row| (row["ruleId"].clone(), row["level"].clone())).collect();
    let rules = list(&run["tool"]["driver"]["rules"]).into_iter();
    let mut set = rules.map(|rule| (rule["id"].clone(), rule["defaultConfiguration"].clone()));
    // Nothing but the level: a rule that is switched off hides its findings in other tools.
    let is_right = |(id, set): &(Value, Value)| found.iter().any(|(rule, level)| rule == id && *set == serde_json::json!({"level": level}));
    let (id, set) = set.find(|rule| !is_right(rule))?;
    Some(format!("the rule {id} has the setting {set}, its findings have another level"))
}

/// What another tool stumbles over: a text that is no JSON, or SARIF that breaks its public schema or says of a rule
/// something else than of its findings.
fn unreadable(form: &str, out: &str) -> Option<String> {
    let report: Value = match serde_json::from_str(out) {
        Ok(report) => report,
        Err(why) => return Some(format!("no valid JSON: {why}")),
    };
    if !form.starts_with("sarif") {
        return None;
    }
    let rules = report["runs"][0]["tool"]["driver"]["rules"].as_array().into_iter().flatten();
    let mut untitled = rules.filter(|rule| rule["shortDescription"]["text"].as_str().is_none_or(str::is_empty));
    let title = untitled.next().map(|rule| format!("the rule {} has no title", rule["id"]));
    schema::sarif_fault(&report).or_else(|| wrong_level(out)).or(title)
}

/// What is wrong with an output: another exit code or the first line that differs.
fn difference(form: &str, wanted: &(String, String), printed: &Printed) -> Option<String> {
    let code = format!("exit {}", printed.code.unwrap_or(-1));
    if code != wanted.0 {
        return Some(format!("{code}, not {}", wanted.0));
    }
    let (wanted, got) = (reviewed(form, &wanted.1), reviewed(form, &printed.out));
    let (wanted, got): (Vec<&str>, Vec<&str>) = (wanted.lines().collect(), got.lines().collect());
    let Some(line) = (0..wanted.len().max(got.len())).find(|&i| wanted.get(i) != got.get(i)) else {
        return noise(printed).or_else(|| unreadable(form, &printed.out));
    };
    let shown = |lines: &[&str]| lines.get(line).map_or("nothing", |line| line.trim()).to_owned();
    Some(format!("line {}: {:?}, not {:?}", line + 1, shown(&got), shown(&wanted)))
}

/// Only the text says it, once, and only if every version of the files has settings of version 1.
const OLDER: &str = "The settings in .goodfence/ are of version 1 and count as before. For its owner: `goodfence migrate --write` makes version 2 of them, in a change of its own.";

/// The text for people, made from the JSON report. What the report does not say stands in `bytes-words.txt`.
fn told(report: &Value, is_older: bool) -> Vec<String> {
    let own = |name: &str, sign: char| {
        let rest = |line: &'static str| line.strip_prefix(name)?.strip_prefix(' ')?.strip_prefix(sign)?.strip_prefix(' ');
        include_str!("bytes-words.txt").lines().find_map(rest)
    };
    let list = |key: &str| report[key].as_array().into_iter().flatten().map(|line| line.as_str().unwrap_or("?").to_owned());
    let mut lines: Vec<String> = list("notices").chain(is_older.then(|| OLDER.to_owned())).collect();
    let (is_ok, warn, waived) = (report["ok"] == true, &report["warn"], list("waived").count());
    let (status, plural) = (if is_ok { "OK" } else { "FAIL" }, if *warn == 1 { "" } else { "s" });
    let blocking = &report["hard_fail"];
    lines.push(format!("goodfence check: {status} ({blocking} blocking, {warn} warning{plural}, {waived} waived)"));
    lines.extend(list("waived"));
    let mut said = BTreeSet::new();
    for row in report["findings"].as_array().into_iter().flatten() {
        let keys = ["severity", "rule", "file", "symbol", "actual", "expected", "detail"];
        let [severity, rule, file, symbol, actual, expected, detail] = keys.map(|key| row[key].as_str().unwrap_or("?"));
        let what = match own(actual, ':') {
            _ if rule == "goodfence-baseline-invalid" => actual.to_owned(),
            Some(cause) => format!("{cause} ({actual}), expected {expected}"),
            None if symbol == file || symbol == actual ||
                serde_json::from_str::<Vec<String>>(symbol).is_ok_and(|mark| mark.last().is_some_and(|last| last == actual)) => format!("{actual}, expected {expected}"),
            None => format!("{symbol}: {actual}, expected {expected}"),
        };
        lines.push(format!("{severity} {rule} {file}:{} {what}", row["line"]));
        let why = match (own(rule, '='), own(rule, '+')) {
            (Some(own), _) => own.to_owned(),
            (_, Some(way)) => format!("{}. {way}", detail.strip_suffix('.').unwrap_or(detail)),
            _ => detail.to_owned(),
        };
        // Without a reason there is no line for it, also no empty one.
        if !why.is_empty() && why != actual && said.insert(why.clone()) {
            lines.push(format!("    {why}"));
        }
    }
    lines.extend((!is_ok).then(|| "Next: repair what HARD FAIL names, then run `goodfence check` again.".to_owned()));
    lines
}

fn text_fault(text: &str, report: &Value, is_older: bool) -> Option<String> {
    let (wanted, got) = (told(report, is_older), text.lines().collect::<Vec<_>>());
    let line = (0..wanted.len().max(got.len())).find(|&i| wanted.get(i).map(String::as_str) != got.get(i).copied())?;
    Some(format!("line {}: {:?}, the report says {:?}", line + 1, got.get(line), wanted.get(line)))
}

/// Outputs that are recorded and that nobody asked for.
fn unasked(recorded: &Outputs, items: &[Item]) -> Verdict {
    let is_asked = |(title, form): &&(String, String)| {
        items.iter().any(|item| item.title() == title && forms(item).any(|(name, _)| name == form))
    };
    let mut verdict = Verdict::default();
    let left = recorded.keys().filter(|key| !is_asked(key));
    left.for_each(|(title, form)| verdict.open(format!("{title} {form}: recorded, and no such case was asked")));
    verdict
}

fn prove(item: &Item, built: &Built, engine: &[String], recorded: &Outputs) -> Verdict {
    let mut verdict = Verdict::default();
    let is_held = item.runs()[0].mark == crate::case::Mark::Same;
    let mut json = None;
    for (form, args) in forms(item) {
        let place = format!("{} {form}", item.title());
        let Some(wanted) = recorded.get(&(item.title().to_owned(), (*form).to_owned())) else {
            verdict.open(format!("{place}: no recorded output"));
            continue;
        };
        let got = print(engine, built, args);
        // The file has the same bytes that the program would print, and the program prints nothing.
        let to_file = [*args, &["--output", "../written"]].concat();
        let silent = print(engine, built, &to_file);
        let path = built.top.join("written");
        let written = std::fs::read_to_string(&path).map(|text| settled(&text, &built.top)).unwrap_or_default();
        let _ = std::fs::remove_file(&path);
        match difference(form, wanted, &got) {
            None if form.ends_with("-refused") => verdict.good(),
            None if silent.code == got.code && silent.out.is_empty() && noise(&silent).is_none() && written == got.out => verdict.good(),
            None => {
                let why = silent.err.lines().next().unwrap_or("");
                verdict.open(format!("{place}: `--output` writes something else than the program prints: {why}"));
            }
            // Refuses the format, or the finding itself is still open.
            Some(what) if !is_held || got.out.is_empty() || got.code == Some(2) && !wanted.0.ends_with('2') => {
                verdict.open(format!("{place}: {what}"));
            }
            Some(what) => verdict.red(format!("{place}: {what}")),
        }
        if *form == "json" && got.code != Some(2) {
            json = serde_json::from_str::<Value>(&got.out).ok().map(|report| (got.code, report));
        }
    }
    let text = print(engine, built, &[]);
    // A second spelling of the folder stops the check before that, and a policy for one clone has a line of its own.
    let is_older = item.trees().iter().all(|tree| {
        let own = tree.get(".goodfence/config.toml").is_some_and(|file| String::from_utf8_lossy(&file.data).contains("mode = \"local\""));
        tree.contains_key(".goodfence/baseline.toml") && !own && !tree.keys().any(|path| path.starts_with(".GoodFence/"))
    });
    let fault = |(code, report): (Option<i32>, Value)| match text_fault(&text.out, &report, is_older) {
        None if code != text.code => Some(format!("exit {:?}, the report {code:?}", text.code)),
        None => noise(&text),
        fault => fault,
    };
    match json.map(fault) {
        Some(None) => verdict.good(),
        Some(Some(what)) => verdict.red(format!("{} text: {what}", item.title())),
        None => verdict.open(format!("{} text: no report to compare it with", item.title())),
    }
    verdict
}

#[test]
fn bytes_of_every_output() {
    let (items, recorded, engine) = (items(), recorded(), corpus::engine());
    let workshop = Workshop::new("bytes");
    let one = |item: &Item| workshop.with(item, |built| prove(item, built, &engine, &recorded));
    let judged = corpus::each(&items, one).into_iter().chain([unasked(&recorded, &items)]);
    judged.collect::<Verdict>().settle("bytes");
}

#[test]
#[ignore = "reproducer: PROOF_REFERENCE=<command of v0.18.0> cargo test --test proof -- --ignored bytes_are_recorded"]
fn bytes_are_recorded() {
    record(&std::env::var("PROOF_REFERENCE").expect("NOT READY: PROOF_REFERENCE is the command of v0.18.0"));
}

#[test]
fn bytes_take_a_decision_only_with_a_reason_and_a_place() {
    let block = "# what it is\n\n== a json\ndecided: the owner said so\n- exit 1\n+ exit 0\n\n-   old\n-   x\n+   new\n\n- gone\n";
    let changes = &decisions(block)["a json"];
    assert_eq!(decided("exit 1\n  x\n  old\n  x\ngone\n", changes), Ok("exit 0\n  x\n  new\n".into()));
    for wrong in ["exit 1\n  old\n  y\ngone\n", "exit 1\n  old\n  x\ngone\ngone\n", "exit 1\n old\n  x\ngone\n"] {
        assert!(decided(wrong, changes).is_err(), "{wrong:?}");
    }
    let unclear = ["\n== a json\n- old\n+ new\n", "\n== a json\ndecided: so\n", "\n== a json\ndecided: so\n+ new\n",
        "\n== a json\ndecided: so\n- old\nnew\n", "\n== a json\ndecided: so\n- old\n\n== a json\ndecided: so\n- old\n"];
    for block in unclear {
        assert!(std::panic::catch_unwind(|| decisions(block)).is_err(), "{block:?}");
    }
}

/// One finding of two is lost, one is there twice, two change places, or a word differs.
#[test]
fn bytes_notice_lost_and_doubled_findings() {
    let row = |line: &u32| {
        serde_json::json!({"severity": "HARD FAIL", "rule": "r", "file": "a.py", "line": line, "symbol": "f",
            "actual": "bare CR", "expected": "LF", "detail": "Take it out."})
    };
    let report = |lines: &[u32]| {
        let rows: Vec<Value> = lines.iter().map(row).collect();
        let report = serde_json::json!({"ok": false, "hard_fail": lines.len(), "warn": 0, "findings": rows});
        serde_json::to_string_pretty(&report).expect("JSON") + "\n"
    };
    let printed = |out: String| Printed { code: Some(1), out, err: String::new() };
    let wanted = ("exit 1".to_owned(), report(&[2, 5]));
    assert_eq!(difference("json", &wanted, &printed(report(&[2, 5]))), None);
    for wrong in [report(&[2]), report(&[2, 5, 5]), report(&[5, 2]), report(&[2, 5]).replace("\"r\"", "\"s\"")] {
        assert!(difference("json", &wanted, &printed(wrong.clone())).is_some(), "{wrong}");
    }
    assert!(difference("json", &wanted, &Printed { code: Some(0), ..printed(report(&[2, 5])) }).is_some(), "the exit code");
    let right = report(&[2, 5]);
    for out in [right.replace('\n', "\r\n"), format!("\n{right}"), format!("{right}\n"), right.trim().to_owned()] {
        assert!(difference("json", &wanted, &printed(out.clone())).is_some(), "{out:?}");
    }
    let says = |code, err: &str| noise(&Printed { code: Some(code), err: err.to_owned(), ..printed(right.clone()) });
    assert!(says(1, "no file was checked\n").is_some() && says(2, "why\nno file was checked\n").is_some(), "a second message");
    assert!(says(1, "").is_none() && says(2, "why\n").is_none());
    let sarif = |level: &str| {
        let rule = serde_json::json!({"id": "r", "defaultConfiguration": {"level": level}});
        let results = serde_json::json!([{"ruleId": "r", "level": "error"}]);
        serde_json::json!({"runs": [{"tool": {"driver": {"rules": [rule]}}, "results": results}]}).to_string()
    };
    assert!(wrong_level(&sarif("error")).is_none() && wrong_level(&sarif("none")).is_some());
    let json: Value = serde_json::from_str(&report(&[2, 5])).expect("JSON");
    let head = "goodfence check: FAIL (2 blocking, 0 warnings, 0 waived)\n".to_owned();
    let text = |lines: &[u32]| {
        let rows = lines.iter().map(|line| format!("HARD FAIL r a.py:{line} f: bare CR, expected LF\n"));
        let next = "Next: repair what HARD FAIL names, then run `goodfence check` again.\n";
        head.clone() + &rows.collect::<String>().replacen("LF\n", "LF\n    Take it out.\n", 1) + next
    };
    let right = text(&[2, 5]);
    assert_eq!(text_fault(&right, &json, false), None);
    let older = format!("{OLDER}\n{right}");
    assert_eq!(text_fault(&older, &json, true), None);
    assert!(text_fault(&older, &json, false).is_some() && text_fault(&right, &json, true).is_some());
    assert!(text_fault(&format!("{OLDER}\n{older}"), &json, true).is_some(), "twice");
    let silent: Value = serde_json::from_str(&report(&[2, 5]).replace("Take it out.", "")).expect("JSON");
    assert_eq!(text_fault(&right.replace("    Take it out.\n", ""), &silent, false), None);
    assert!(text_fault(&right.replace("Take it out.", ""), &silent, false).is_some(), "an empty line in place of a reason");
    let untrue = [("bare CR", "Everything is fine"), ("LF", "CR"), ("f: ", "g: "), ("Take it out", "Ignore it"), ("FAIL (", "OK (")];
    let untrue = untrue.map(|(word, other)| right.replacen(word, other, 1));
    for wrong in [text(&[2]), text(&[2, 5, 5]), text(&[5, 2]), right.clone() + "Everything is fine\n"].iter().chain(&untrue) {
        assert!(text_fault(wrong, &json, false).is_some(), "{wrong}");
    }
}

/// Reports with the right lines that another tool cannot read, or reads as something else.
#[test]
fn bytes_notice_a_report_that_other_tools_cannot_use() {
    let (items, recorded, workshop) = (items(), recorded(), Workshop::new("bytes-unreadable"));
    let item = items.iter().find(|item| item.title() == "bare-cr").expect("the case");
    let wanted = |form: &str| &recorded[&("bare-cr".to_owned(), form.to_owned())];
    let printed = |out: String| Printed { code: Some(1), out, err: String::new() };
    let [json, sarif] = workshop.with(item, |built| [0, 1].map(|form| print(&corpus::engine(), built, FORMS[form].1).out));
    assert_eq!(difference("json", wanted("json"), &printed(json.clone())), None);
    assert_eq!(difference("sarif", wanted("sarif"), &printed(sarif.clone())), None);
    let is_noticed = |form: &str, out: &str| difference(form, wanted(form), &printed(out.to_owned())).is_some();
    let comma = |out: &str| format!("{},\n}}\n", out.trim_end().strip_suffix("\n}").expect("the end"));
    assert!(is_noticed("json", &comma(&json)) && is_noticed("sarif", &comma(&sarif)), "a comma before the end");
    let set = "\"defaultConfiguration\": {\n";
    let start = sarif.find(set).expect("a setting") + set.len();
    let end = start + sarif[start..].find('}').expect("its end");
    let with = |inside: &str| format!("{}{inside}{}", &sarif[..start], &sarif[end..]);
    for inside in ["\"level\": \"error\",\n\"enabled\": false\n", "", "\"level\": \"warning\"\n", "\"level\": \"error\",\n\"of\": 1\n"] {
        assert!(is_noticed("sarif", &with(inside)), "{inside:?}");
    }
    for (text, other) in [("\"shortDescription\"", "\"title\""), ("\"text\": \"File has", "\"words\": \"File has")] {
        assert!(sarif.contains(text) && is_noticed("sarif", &sarif.replacen(text, other, 1)), "{other}");
    }
    let report: Value = serde_json::from_str(&sarif).expect("JSON");
    for (place, value) in [("/version", "2.0.0"), ("/runs/0/results/0/level", "fatal"), ("/$schema", "a b")] {
        let mut broken = report.clone();
        *broken.pointer_mut(place).expect("the place") = value.into();
        assert!(schema::sarif_fault(&broken).is_some(), "{place}: {value}");
    }
}

/// An empty file, one that was cut short, and a case that is gone.
#[test]
fn bytes_notice_missing_cases() {
    let (items, recorded) = (items(), recorded());
    assert!(unasked(&recorded, &items).open.is_empty());
    assert!(!unasked(&recorded, &items[1..]).open.is_empty(), "a case is gone");
    let (workshop, engine) = (Workshop::new("bytes-missing"), corpus::engine());
    let item = items.iter().find(|item| item.title() == "bare-cr").expect("the case");
    let verdict = workshop.with(item, |built| prove(item, built, &engine, &Outputs::new()));
    assert_eq!((verdict.good, verdict.open.len()), (0, forms(item).count() + 1), "no output is recorded, and no report for the text");
}
