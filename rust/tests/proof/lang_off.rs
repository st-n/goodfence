//! Asks a program that finds the owner of no import. The recorded answers have to notice it, else they would also let a
//! language pass that finds nothing.
//!
//! The switch `lang_off:<language>=on` is only in a build with `failpoints`.

use crate::corpus::{self, Item};
use crate::verdict::Verdict;

/// So many cases have to notice it for each feature, and so many for the whole language.
const PER_FEATURE: usize = 5;
const PER_LANGUAGE: usize = 50;

fn has(item: &Item, text: &str) -> bool {
    let has = |data: &[u8]| memchr::memmem::find(data, text.as_bytes()).is_some();
    item.trees().into_iter().flatten().any(|(path, entry)| path.ends_with(text) || has(&entry.data))
}

/// One recorded import that has an owner: does the program answer it, and does the answer change when it finds no owners?
/// Where nothing is found, a program that finds nothing is right, so such an answer cannot notice it.
struct Asked<'a> {
    item: &'a Item,
    label: &'a str,
    /// An answer of `check`, else one of `facts`.
    is_check: bool,
    /// The label says that the program does not give the answer yet. It counts as one that does not notice.
    is_awaited: bool,
    solved: bool,
    notices: bool,
}

/// So many answers of `facts` and so many of `check` have an owner and notice. Each number may only grow: an answer that
/// is lost has no other one to stand for it, least of all one of the other command.
///
/// `check` names a forbidden import in the same way whether it finds the owner or not, so many of its answers cannot
/// notice. Only its own number holds them; the share is one of `facts`.
fn judge(lang: &str, owners: [usize; 2], features: &[(&str, &str)], asked: &[Asked<'_>]) -> Verdict {
    let mut verdict = Verdict::default();
    for (command, is_check, owners) in [("facts", false, owners[0]), ("check", true, owners[1])] {
        let count = asked.iter().filter(|one| one.notices && one.is_check == is_check).count();
        if count < owners {
            verdict.open(format!("{lang}: {count} answers of `{command}` with an owner notice it, there were {owners}"));
        }
    }
    let notices = |text: &str| asked.iter().filter(|one| one.notices && has(one.item, text)).count();
    let facts = asked.iter().filter(|one| !one.is_check);
    let (all, count) = (facts.clone().filter(|one| one.notices).count(), facts.count());
    if all * 10 < count * 9 {
        verdict.open(format!("{lang}: {all} of {count} answers with an owner notice a program that finds nothing, 9 of 10 are needed"));
    } else if all < PER_LANGUAGE {
        verdict.open(format!("{lang}: {all} answers notice a program that finds nothing, {PER_LANGUAGE} are needed"));
    } else {
        verdict.good();
    }
    for (feature, text) in features {
        match notices(text) {
            n if n < PER_FEATURE => verdict.open(format!("{lang}, {feature}: {n} answers notice it, {PER_FEATURE} are needed")),
            _ => verdict.good(),
        }
    }
    asked.iter().filter(|one| !one.solved && !one.is_awaited).for_each(|one| verdict.open(format!("{}: {}", one.item.place(), one.label)));
    verdict
}

#[cfg(unix)]
fn blind(engine: &[String], lang: &str) -> Vec<String> {
    let switch = format!("GOODFENCE_FAILPOINT_SPEC=lang_off:{lang}=on");
    [vec!["env".to_owned(), switch], engine.to_vec()].concat()
}

/// Whether a program without owners decided the case and decided it otherwise. A crash or a refusal says nothing about
/// the imports, and a crash can end with 1 too: only a finding shows that the program judged.
#[cfg(unix)]
fn notices(recorded: &[String], blind: &[String]) -> bool {
    let is_decided = match blind.first().map(String::as_str) {
        Some("exit 0") => true,
        // The second is a finding in SARIF.
        Some("exit 1") => blind.iter().any(|line| line.starts_with("HARD FAIL ") || line.starts_with("error goodfence-")),
        _ => false,
    };
    blind != recorded && is_decided
}

/// A build without `failpoints` does not have the switch: it says the same with it and without it.
#[cfg(all(unix, not(feature = "failpoints")))]
#[test]
fn lang_off_is_no_switch_of_the_shipped_program() {
    let program = std::fs::read(env!("CARGO_BIN_EXE_goodfence")).expect("the program");
    for text in ["lang_off", "GOODFENCE_FAILPOINT_SPEC"] {
        assert!(memchr::memmem::find(&program, text.as_bytes()).is_none(), "the shipped program has the text `{text}`");
    }
    let workshop = corpus::Workshop::new("shipped");
    let engine = corpus::engine();
    let items = corpus::items("python-imports.txt");
    let changed = corpus::each(&items, |item| workshop.ask(&engine, item) != workshop.ask(&blind(&engine, "python"), item));
    assert!(!changed.contains(&true), "a variable of the environment changes the answer");
}

/// A run without `failpoints` asks about no language. This makes it visible, and `--include-ignored` fails.
#[cfg(not(all(unix, feature = "failpoints")))]
#[test]
#[ignore = "reproducer: cargo test --features failpoints --test proof lang_off"]
fn lang_off_of_every_language() {
    panic!("NOT READY: no language was asked, `--features failpoints` has the switch");
}

/// The golden cases, with and without the owners of the imports.
#[cfg(all(unix, feature = "failpoints"))]
mod languages {
    use super::{Asked, blind, judge, notices};
    use crate::case::{Mark, Run};
    use crate::corpus::{self, Body, Item, Workshop};

    struct Language {
        name: &'static str,
        /// Recorded answers of `facts` and of `check`, see `judge`.
        owners: [usize; 2],
        /// What it can do, each with a text that the files of a case have if it needs it.
        features: &'static [(&'static str, &'static str)],
    }

    /// Only C# has roles: a policy that names one for another language is refused.
    const LANGUAGES: [Language; 7] = [
        Language { name: "python", owners: [71, 21], features: &[
            ("relative import", "from ."),
            ("package", "__init__.py"),
            ("import at run time", "importlib"),
        ] },
        Language { name: "csharp", owners: [79, 3], features: &[
            ("alias", "using X ="),
            ("static import", "using static "),
            ("global import", "global using "),
            ("editor guard", "UNITY_EDITOR"),
            ("assembly", ".asmdef"),
            ("role", "_role = "),
            ("external namespace", "external_namespaces"),
        ] },
        Language { name: "jsts", owners: [279, 2], features: &[
            ("alias in tsconfig.json", "\"paths\""),
            ("package imports", "\"imports\""),
            ("package exports", "\"exports\""),
            ("workspace", "workspaces"),
            ("base folder", "baseUrl"),
            ("inherited settings", "\"extends\""),
        ] },
        Language { name: "cpp", owners: [228, 2], features: &[
            ("search profile", "[[layers.cpp.search]]"),
            ("include folder", "include_roots"),
            ("quote folder", "quote_roots"),
            ("external header", "external_headers"),
            ("generated header", "generated_headers"),
            ("guard", "#if"),
        ] },
        Language { name: "wgsl", owners: [70, 2], features: &[
            ("package folder", "package_root"),
            ("package", "[[layers.wgsl.package]]"),
            ("import path", "#define_import_path"),
            ("guard", "#ifdef"),
            ("alias", " as "),
            ("parent module", "super::"),
        ] },
        Language { name: "hlsl", owners: [93, 2], features: &[
            ("search profile", "[[layers.hlsl.search]]"),
            ("include folder", "include_roots"),
            ("mount", "[[layers.hlsl.mount]]"),
            ("external file", "external_includes"),
            ("guard", "#if"),
        ] },
        Language { name: "gdshader", owners: [88, 2], features: &[
            ("project folder", "project_root"),
            ("absolute path", "res://"),
            ("relative path", "../"),
            ("guard", "#if"),
        ] },
    ];

    /// The recorded answer says where an import of the language leads: to a file, or to something outside.
    fn names_owner(item: &Item, run: &Run, lang: &str) -> bool {
        let leads = |line: &String| line.strip_prefix("  edge ").and_then(|rest| rest.split(' ').nth(1)).is_some_and(|kind| kind != "unresolved");
        match &item.body {
            Body::Source(_) => {
                item.file.starts_with(&format!("{lang}-")) && run.answer.iter().any(leads)
            }
            Body::Case(_) => {
                // One line of version 2 stands for all imports of a language in a file, with an owner or without one.
                // Where they lead stands in the answer of `facts` in the same case.
                let named = format!("layer imports {lang}");
                let counts = |run: &Run| run.answer.iter().any(|line| line.contains(" goodfence-layer-forbidden ") && line.contains(&named));
                let has_owner = |run: &Run| run.answer.iter().any(leads);
                // Only imports with an owner close a cycle.
                let is_cycle = |line: &String| line.contains(" goodfence-cycle-") && line.contains(&format!(" {lang}:"));
                run.answer.iter().any(is_cycle) || item.runs().iter().any(has_owner) && (counts(run) || has_owner(run) && item.runs().iter().any(counts))
            }
        }
    }

    /// The golden cases of one language, with and without the owners of its imports.
    fn prove(lang: &str) {
        let Language { owners, features, .. } = LANGUAGES.iter().find(|one| one.name == lang).expect("the features of the language");
        let (workshop, engine) = (Workshop::new(lang), corpus::engine());
        let items = corpus::items("");
        let picked: Vec<(&Item, usize)> = items
            .iter()
            .flat_map(|item| item.runs().iter().enumerate().map(move |(i, run)| (item, i, run)))
            .filter(|(item, _, run)| run.mark != Mark::Dropped && names_owner(item, run, lang))
            .map(|(item, i, _)| (item, i))
            .collect();
        let blind = blind(&engine, lang);
        let asked = corpus::each(&picked, |(item, i)| {
            let run = &item.runs()[*i];
            let solved = workshop.with(item, |built| built.ask(&engine, run).0 == run.answer);
            // An answer that is wrong anyway proves nothing.
            let notices = solved && workshop.with(item, |built| notices(&run.answer, &built.ask(&blind, run).0));
            Asked { item, label: &run.label, is_check: run.args[0] == "check", is_awaited: run.mark != Mark::Same, solved, notices }
        });
        judge(lang, *owners, features, &asked).settle(&format!("lang_off {lang}"));
    }

    #[test]
    fn lang_off_leaves_out_no_language() {
        let mut names = LANGUAGES.map(|one| one.name);
        names.sort_unstable();
        assert_eq!(names[..], corpus::languages());
        // The test of each one stands below.
        let has_test = |name: &&str| include_str!("lang_off.rs").contains(&format!("        prove(\"{name}\");\n"));
        assert_eq!(names.iter().filter(|name| !has_test(name)).count(), 0);
    }

    #[test]
    fn lang_off_python() {
        prove("python");
    }
    #[test]
    fn lang_off_csharp() {
        prove("csharp");
    }
    #[test]
    fn lang_off_jsts() {
        prove("jsts");
    }
    #[test]
    fn lang_off_cpp() {
        prove("cpp");
    }
    #[test]
    fn lang_off_wgsl() {
        prove("wgsl");
    }
    #[test]
    fn lang_off_hlsl() {
        prove("hlsl");
    }
    #[test]
    fn lang_off_gdshader() {
        prove("gdshader");
    }
}

/// Answers that notice nothing, or cases that cover a feature too thinly, are never a proof.
#[test]
fn lang_off_needs_answers_that_notice() {
    let items = corpus::items("csharp-imports.txt");
    let features = [("everything", "")];
    let asked = |notices: &dyn Fn(usize) -> bool, solved, is_awaited| -> Vec<Asked<'_>> {
        items.iter().enumerate().map(|(i, item)| Asked { item, label: "todo", is_check: false, is_awaited, solved, notices: notices(i) }).collect()
    };
    let (all, most) = (items.len(), (items.len() * 9).div_ceil(10));
    assert!(all > PER_LANGUAGE);
    assert!(judge("csharp", [most, 0], &features, &asked(&|i| i < most, true, false)).is_proven());
    assert!(!judge("csharp", [0, 0], &features, &asked(&|i| i + 1 < most, true, false)).is_proven(), "less than 9 of 10");
    assert!(judge("csharp", [all, 0], &features, &asked(&|_| true, true, false)).is_proven());
    assert!(!judge("csharp", [all + 1, 0], &features, &asked(&|_| true, true, false)).is_proven(), "a case is lost");
    let last_is_check = || asked(&|_| true, true, false).into_iter().enumerate().map(|(i, one)| Asked { is_check: i + 1 == all, ..one }).collect::<Vec<_>>();
    assert!(judge("csharp", [all - 1, 1], &features, &last_is_check()).is_proven());
    assert!(!judge("csharp", [all - 2, 2], &features, &last_is_check()).is_proven(), "`facts` does not stand for a lost `check`");
    let silent_check = || last_is_check().into_iter().map(|one| Asked { notices: !one.is_check, ..one }).collect::<Vec<_>>();
    assert!(!judge("csharp", [all - 1, 1], &features, &silent_check()).is_proven(), "`check` is silent, and `facts` of the same case is not");
    assert!(!judge("csharp", [0, 0], &features, &asked(&|i| i < most, false, false)).is_proven(), "wrong answers");
    assert!(judge("csharp", [most, 0], &features, &asked(&|i| i < most, false, true)).is_proven(), "an answer that nobody expects yet");
    let few = |count: usize| asked(&|_| true, true, false).into_iter().take(count).collect::<Vec<_>>();
    assert!(judge("csharp", [0, 0], &features, &few(PER_LANGUAGE)).is_proven());
    assert!(!judge("csharp", [0, 0], &features, &few(PER_LANGUAGE - 1)).is_proven(), "a small sample");
    let rare = [("rare", "no file has this text")];
    assert!(!judge("csharp", [all, 0], &rare, &asked(&|_| true, true, false)).is_proven(), "no case for the feature");
    assert!(!judge("csharp", [0, 0], &features, &[]).is_proven(), "no case at all");
}

#[cfg(unix)]
#[test]
fn lang_off_takes_no_crash_for_an_answer() {
    let answer = |lines: &[&str]| lines.iter().map(|line| (*line).to_owned()).collect::<Vec<_>>();
    let recorded = answer(&["exit 1", "HARD FAIL goodfence-layer-forbidden a.ts:1 x"]);
    assert!(notices(&recorded, &answer(&["exit 0"])) && !notices(&recorded, &recorded));
    for crash in ["exit 101 (no known cause)", "exit killed (no known cause)", "exit 2 (not supported)", "exit 1 (not supported)", "exit 1"] {
        assert!(!notices(&recorded, &answer(&[crash])), "{crash}");
    }
    assert!(!notices(&recorded, &answer(&["exit 1", "WARN goodfence-file-size-warn a.ts:1 x"])), "a warning does not end with 1");
    assert!(notices(&recorded, &answer(&["exit 1", "HARD FAIL goodfence-layer-unresolved a.ts:1 x"])));
}
