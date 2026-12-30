//! From rust/ with GOODFENCE_TEST_BIN set to the absolute path of published 0.18.0,
//! GOODFENCE_LAYER_LONG=1 cargo test --locked --test cargo_layers projects:: -- --nocapture
//! prints the digest and answers in projects.txt. The digest binds both trees to the oracle.
//! P passes, W warns, F forbids, U cannot resolve, B does both and X is a broken check.
//! A small letter in projects.txt: 0.18.0 finds the same before the change. It stops there, and this program warns.
use super::{BASELINE, Repo, Value, text};
use rayon::prelude::*;
use std::{collections::BTreeMap, process::Command};

#[derive(Clone, Copy, Debug, PartialEq)]
enum Visibility { Seen, Excluded, Generated, Vendor, Ignored, Both, Missing }
use Visibility::*;

#[derive(Clone, Copy, Debug, PartialEq, serde::Serialize)]
enum Edit { Declare, Include, Import, Dependency, Glob, Private, Twins, Alias, Local, Reexport, MoveMacro, Ignore, Remove, Inline }
use Edit::*;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Rule { File, Folder, Parent, Elsewhere, External }
use Rule::*;

const EXAMPLES: &[(&str, Edit, Visibility, Rule, &str)] = &[
    ("unrelated module", Declare, Excluded, Elsewhere, "PW"),
    ("forbidden module", Declare, Generated, File, "F"),
    ("ignored and excluded", Import, Both, Elsewhere, "PW"),
    ("ignored under external rule", Declare, Ignored, External, "PW"),
    ("renamed dependency", Dependency, Vendor, Elsewhere, "PW"),
    ("parent of excluded module", Import, Generated, Parent, "PW"),
    ("empty glob over library name", Glob, Excluded, Folder, "FUB"),
    ("private name behind glob", Private, Seen, Folder, "FUB"),
    ("forbidden child in one arm", Twins, Generated, File, "F"),
    ("alias of ignored library", Alias, Ignored, Elsewhere, "U"),
    ("module named like package", Local, Seen, Elsewhere, "PW"),
    ("allowed child in one arm", Twins, Seen, Parent, "PW"),
    ("external name passed on", Reexport, Excluded, External, "FUB"),
    ("move unexpanded macro", MoveMacro, Seen, Elsewhere, "PW"),
];

#[derive(Default)]
struct Tree {
    files: BTreeMap<String, String>,
    dirs: Vec<String>,
    generated: Vec<String>,
    vendor: Vec<String>,
    ignore: String,
}

impl Tree {
    fn put(&mut self, path: &str, body: &str, visibility: Visibility) {
        if matches!(visibility, Ignored | Both) {
            self.ignore.push_str(&format!("/{path}\n"));
        }
        match visibility {
            Excluded | Both => self.dirs.push(path.rsplit('/').nth(1).unwrap().into()),
            Generated => self.generated.push(path.into()),
            Vendor => self.vendor.push(path.into()),
            Missing => return,
            Seen | Ignored => {}
        }
        self.files.insert(path.into(), body.into());
    }
}

#[derive(serde::Serialize)]
struct Project {
    name: String,
    base: BTreeMap<String, String>,
    change: BTreeMap<String, String>,
    edit: Edit,
    owners: Vec<&'static str>,
    target: &'static str,
    except: bool,
}

const CLIENT: &str = "src/client.rs";
const PB: &str = "src/pb/mod.rs";
const LIB: &str = "made/lib.rs";
const MASKS: [Visibility; 7] = [Seen, Excluded, Generated, Vendor, Ignored, Both, Missing];

const EDITS: [Edit; 14] = [Declare, Import, Dependency, Glob, Private, Twins, Alias, Local, Reexport, MoveMacro, Ignore, Remove, Inline, Include];
const RULES: [Rule; 5] = [File, Folder, Parent, Elsewhere, External];
const SHORT: usize = EXAMPLES.len() + 200;
const ROUND: usize = EDITS.len() * MASKS.len() * RULES.len();

fn project(seed: usize) -> Project {
    let random = blake3::hash(&(seed as u64).to_le_bytes());
    let b = random.as_bytes();
    let pick = |i: usize, n| b[i] as usize % n;
    let example = EXAMPLES.get(seed);
    // The longer run pairs each combination with a second draw without a caller exception.
    let (edit, mask, rule) = match example {
        Some(&(_, edit, mask, rule, _)) => (edit, mask, rule),
        None if seed < SHORT => (EDITS[pick(0, EDITS.len())], MASKS[pick(1, MASKS.len())], RULES[pick(2, RULES.len())]),
        None => {
            let n = (seed - SHORT) % ROUND;
            (EDITS[n % EDITS.len()], MASKS[n / EDITS.len() % MASKS.len()], RULES[n / EDITS.len() / MASKS.len()])
        }
    };
    let named = example.is_some();
    let mut tree = Tree::default();
    let mut change = BTreeMap::new();
    let mut manifest = "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n".to_owned();
    let binary = matches!(edit, Glob | Private | Alias | Local | Reexport);
    let root = if binary { "src/main.rs" } else { "src/lib.rs" };
    let mut base = if binary { "fn main() {}\n".to_owned() } else { String::new() };
    let parent = if edit == Twins { "src/real/sys.rs" } else { root };
    let mut client = "";
    let modules = match edit {
        Dependency | Alias | Include => 1,
        Twins | Private => 3,
        _ => 2,
    };
    let guard = if mask == Missing { "#[cfg(any())]\n" } else { "" };
    let (source, file, folder, added) = match edit {
        Declare | Include => {
            tree.put(PB, "pub enum Q { A }\n", mask);
            let declaration = if edit == Include { "include!(\"pb/mod.rs\");" } else { "mod pb;" };
            (root, PB, "src/pb/**", format!("{guard}{declaration}\n"))
        }
        Ignore | Remove => {
            tree.put(PB, "pub struct Q;\n", Seen);
            base.push_str("mod pb;\n");
            (root, PB, "src/pb/**", String::new())
        }
        Import | Inline => {
            let owner = if edit == Inline {
                base.push_str("mod pb { pub enum Q { A } }\n");
                root
            } else {
                base.push_str(&format!("{guard}mod pb;\n"));
                tree.put(PB, "pub enum Q { A }\n", mask);
                PB
            };
            let uses = ["use crate::pb::Q;", "use super::pb::Q;", "use crate::pb;\nuse pb::Q;",
                        "use crate::pb::*;\nuse Q::A;", "use crate::pb as x;\nuse x::Q;"];
            let spelling = if edit == Import && mask == Missing { format!("{guard}{}", uses[0]) }
                else { uses[if named { 0 } else { pick(3, uses.len()) }].into() };
            (CLIENT, owner, "src/pb/**", spelling + "\n")
        }
        Dependency => {
            let hidden = if matches!(mask, Excluded | Generated | Vendor) { mask } else { Seen };
            let own = if named || b[3] < 160 { "own" } else { "helper" };
            manifest.push_str("[dependencies]\nhelper={path='dep'}\n");
            tree.put("dep/Cargo.toml", &format!("[package]\nname='helper'\nversion='1.0.0'\n[lib]\nname='{own}'\n"), hidden);
            tree.put("dep/src/lib.rs", "pub struct Q;\n", if hidden == Excluded { Seen } else { hidden });
            (CLIENT, "dep/Cargo.toml", "dep/**", format!("use {own}::Q;\n"))
        }
        Glob | Private | Alias => {
            let lib = if named || b[4] < 170 { "app" } else { "api" };
            let state = if edit == Alias { mask } else if named || b[5] < 192 { Ignored } else { Seen };
            if state != Missing {
                manifest.push_str(&format!("[lib]\nname='{lib}'\npath='{LIB}'\n"));
                tree.put(LIB, "pub struct Q;\n", state);
            }
            let import = if edit == Alias {
                format!("{guard}use {lib} as x;\n{guard}use x::Q;\n")
            } else {
                let body = if edit == Private { format!("mod {lib} {{}} pub struct W;\n") } else { String::new() };
                tree.put(PB, &body, mask);
                base.push_str(&format!("{guard}mod pb;\n{guard}use pb::*;\n"));
                format!("use {lib}::Q;\n")
            };
            (root, LIB, "made/**", import)
        }
        Twins => {
            manifest.push_str("[features]\nalt=[]\n");
            base.push_str("#[cfg(feature=\"alt\")] #[path=\"alt/sys.rs\"] pub mod sys;\n#[cfg(not(feature=\"alt\"))] #[path=\"real/sys.rs\"] pub mod sys;\n");
            let file = "src/real/child/inner.rs";
            tree.put("src/alt/sys.rs", "pub mod inner { pub struct Q; }\n", Excluded);
            // The second arm may define inner inline instead. Only then does sys.rs own Q.
            let inner = if mask == Missing { "pub mod inner { pub struct Q; }" } else { "#[path=\"child/inner.rs\"] pub mod inner;" };
            tree.put(parent, inner, Seen);
            tree.put(file, "pub struct Q;\n", mask);
            (CLIENT, file, "src/real/**", "use crate::sys::inner::Q;\n".into())
        }
        Local => {
            base.push_str("mod app;\n");
            let file = "src/app/mod.rs";
            tree.put(file, "pub enum Kind { A }\n", if mask == Missing { Seen } else { mask });
            if named || b[5] < 128 {
                client = "use crate::app;\nuse app::*;\nuse Kind::A;\n";
                (root, file, "src/app/**", "use app::Kind;\n".into())
            } else {
                client = "use crate::app;\nuse app::*;\n";
                (CLIENT, file, "src/app/**", "use Kind::A;\n".into())
            }
        }
        Reexport => {
            manifest = manifest.replace("'app'", "'core'");
            base.push_str(&format!("{guard}mod pb;\n"));
            tree.put(PB, "pub use core as x;\n", mask);
            (CLIENT, PB, "src/pb/**", format!("{guard}use crate::pb::x;\n{guard}use x::option::Option as O;\n"))
        }
        MoveMacro => {
            base.push_str("mod m;\n");
            let path = "src/m/mod.rs";
            let body = if named || b[3] < 128 { "macro_rules! mac { () => { mod types; }; }\n" }
                else { "macro_rules! declare { ($name:ident) => { mod inner; }; }\n" };
            tree.put("src/m.rs", body, Seen);
            change.insert(path.into(), body.into());
            (path, path, "src/m/**", String::new())
        }
    };
    base.push_str("mod client;\n");
    let count = if named { 3 } else if matches!(edit, Declare | Remove) { 4 + pick(6, 3) } else { 3 + pick(6, 4) };
    for i in modules..count {
        let state = if named { Seen } else { MASKS[pick(7 + i, MASKS.len())] };
        if state == Missing {
            base.push_str("#[cfg(any())]\n");
        }
        base.push_str(&format!("mod extra{i};\n"));
        tree.put(&format!("src/extra{i}/mod.rs"), "pub struct Extra;\n", state);
    }
    tree.put("Cargo.toml", &manifest, Seen);
    tree.put(root, &base, Seen);
    tree.put(CLIENT, client, Seen);
    if edit == Remove {
        change.insert(root.into(), base.replace("mod pb;\n", ""));
    } else if !added.is_empty() {
        change.insert(source.into(), format!("{}{added}", tree.files[source]));
    }
    // Owners of the new edges only. A private name cannot cross a glob, and an
    // unexpanded macro or disabled import adds no edge. Check both feature builds.
    let owners = match edit {
        MoveMacro | Ignore | Remove => vec![],
        Declare | Include | Import | Alias | Reexport if mask == Missing => vec![],
        Twins => vec![if mask == Missing { parent } else { file }, "src/alt/sys.rs"],
        Dependency => vec![file, "dep/src/lib.rs"],
        Reexport => vec![PB, "core"],
        _ => vec![file],
    };
    let target = match rule {
        File => file,
        Folder => folder,
        Parent => parent,
        Elsewhere => "other/**",
        External => "core",
    };
    let key = if rule == External { "to_external" } else { "to" };
    // An exception protects its source from mixed changes, including moves.
    let exception = match edit {
        Twins if rule == Parent => Some(root),
        Remove | MoveMacro => None,
        _ if !named && seed < SHORT + ROUND && b[13] < 32 => Some(source),
        _ => None,
    };
    let except = exception.map_or(String::new(), |path| format!("except_from=['{path}']\n"));
    let mut from = vec!["Cargo.toml", source];
    if edit == Reexport || (exception == Some(root) && root != source) {
        from.push(root);
    }
    let config = format!("schema=1\nmode='team'\ntarget='main'\nexclude_dirs={:?}\ngenerated_globs={:?}\nvendor_globs={:?}\n\
        [[layers.forbid]]\nid='guard'\nlangs=['rust']\nfrom={from:?}\n{key}=['{target}']\n{except}reason='Keep it out.'\n",
        tree.dirs, tree.generated, tree.vendor);
    tree.put(".goodfence/config.toml", &config, Seen);
    tree.put(".goodfence/baseline.toml", BASELINE, Seen);
    tree.ignore.push_str("/target/\n/Cargo.lock\n");
    tree.files.insert(".gitignore".into(), tree.ignore.clone());
    if edit == Ignore {
        change.insert(".gitignore".into(), tree.ignore + &format!("/{PB}\n"));
    }
    let name = example.map_or_else(|| format!("seed {seed} {edit:?} {mask:?} {rule:?}"), |row| row.0.into());
    Project { name, edit, base: tree.files, change, owners, target, except: exception == Some(source) }
}

fn revision(repo: &Repo, project: &Project, label: &str, files: &BTreeMap<String, String>) {
    for (path, body) in files {
        repo.write(path, body);
    }
    repo.commit(label);
    let features: &[&str] = if project.edit == Twins { &["", "alt"] } else { &[""] };
    for feature in features {
        let out = Command::new(env!("CARGO")).current_dir(&repo.root)
            .args(["check", "--offline", "-j1", "--target-dir", "target", "--features", feature]).output().unwrap();
        assert!(out.status.success(), "{} {label} features={feature} {}", project.name, text(&out.stderr));
    }
}

/// What the check says, and which findings it has, also those that only warn.
fn check(project: &Project) -> (char, char) {
    let repo = Repo::new();
    revision(&repo, project, "base", &project.base);
    repo.git(&["switch", "-q", "-c", "topic"]);
    match project.edit {
        MoveMacro => { repo.git(&["rm", "src/m.rs"]); }
        Ignore => { repo.git(&["rm", "--cached", PB]); }
        Remove => { repo.git(&["rm", PB]); }
        _ => {}
    }
    revision(&repo, project, "change", &project.change);
    let out = repo.goodfence(&["check", "--ci", "--target", "main", "--json"]);
    let report: Value = serde_json::from_slice(&out.stdout).unwrap_or_default();
    if let Some(findings) = report["findings"].as_array() {
        let (mut bits, mut all) = (0, 0);
        for f in findings {
            let bit = match f["rule"].as_str() {
                Some("goodfence-layer-forbidden") => 1,
                Some("goodfence-layer-unresolved") => 2,
                _ => 4,
            };
            all |= bit;
            bits |= if f["severity"] == "WARN" { 0 } else { bit };
        }
        if all < 4 && out.status.code() == Some(i32::from(bits > 0)) && report["ok"] == (bits == 0) {
            return (if findings.is_empty() { 'P' } else { ['W', 'F', 'U', 'B'][bits] }, ['P', 'F', 'U', 'B'][all]);
        }
    }
    eprintln!("{} {} {} {}", project.name, out.status, text(&out.stderr), report);
    ('X', 'X')
}

fn stops(answer: char) -> bool {
    matches!(answer, 'F' | 'U' | 'B')
}

#[test]
fn layer_rules() {
    let cases: Vec<_> = (0..SHORT + 2 * ROUND).map(project).collect();
    let digest = blake3::hash(&serde_json::to_vec(&cases).unwrap());
    let (hash, answers) = include_str!("projects.txt").split_once(char::is_whitespace).unwrap();
    let old: String = answers.split_whitespace().collect();
    let run = if std::env::var_os("GOODFENCE_LAYER_LONG").is_some() { &cases[..] } else { &cases[..SHORT] };
    let pool = rayon::ThreadPoolBuilder::new().num_threads(6).build().unwrap();
    let results: Vec<(char, char)> = pool.install(|| run.par_iter().map(check).collect());
    let actual: String = results.iter().map(|result| result.0).collect();
    println!("answers {digest} {actual}");
    assert_eq!(hash, digest.to_string());
    assert_eq!(old.len(), cases.len());
    assert!(old.chars().all(|c| "PWFUBfub".contains(c)));
    let mut failures = 0;
    let mut counts = BTreeMap::new();
    for (i, (p, answer)) in run.iter().zip(actual.chars()).enumerate() {
        let recorded = old.as_bytes()[i] as char;
        let before = recorded.to_ascii_uppercase();
        let forbidden = !p.except && p.owners.iter().any(|&owner| match p.target.strip_suffix("**") {
            Some(dir) => owner.starts_with(dir),
            None => owner == p.target,
        });
        let failure = match (stops(before), stops(answer), forbidden) {
            _ if answer == 'X' => "error",
            _ if results[i].1 != before => "other findings",
            (false, true, false) => "wrong stop",
            (true, false, true) if answer != 'W' || recorded == before => "wrong pass",
            _ if EXAMPLES.get(i).is_some_and(|row| !row.4.contains(answer)) => "wrong verdict",
            _ => "",
        };
        if i < EXAMPLES.len() || answer != before || !failure.is_empty() {
            println!("{} {before}->{answer} {failure} target={} owners={:?} except={}", p.name, p.target, p.owners, p.except);
        }
        failures += usize::from(!failure.is_empty());
        *counts.entry((before, answer, failure)).or_insert(0) += 1;
    }
    println!("{} accepted {counts:?}", run.len());
    assert_eq!(failures, 0);
}
