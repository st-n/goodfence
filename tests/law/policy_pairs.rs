//! Pairs of policies: whether [`loosened`] sees every one that lets more through.
use super::*;
use crate::{
    authority::Scan,
    cfamily::extract_cfamily,
    check::reduce,
    custody::paths::matches_security_glob,
    facts_types::{FileFacts, LangDialect, PaddedSource},
    gate_configs::{GateEvalConfig, evaluate_gate_configs},
    python::extract_python_v2,
    resolvers::classify_source,
};

fn try_read(text: &str, baseline: Option<&str>) -> FenceResult<Rules> {
    let mut policy = Sources::from([(FILES[0].into(), text.as_bytes().to_vec())]);
    policy.extend(baseline.map(|text| (FILES[1].into(), text.as_bytes().to_vec())));
    Ok(read(&policy)?.unwrap())
}

fn texts(old: &Rules, new: &Rules) -> Vec<String> {
    loosened(old, new).unwrap().into_iter().map(|finding| finding.anchor).collect()
}

/// Harmless pairs that are reported all the same, and why the two texts cannot settle it.
const KEPT: [(&str, &str); 9] = [
    ("generated_globs-narrower", "faults in the files that are read again make room"),
    ("vendor_globs-narrower", "faults in the files that are read again make room"),
    ("migration-defaults", "the old default leaves out more folders, and a real migration writes them down"),
    ("excluded-resolution-target-still-forbidden", "the rule forbids one such folder, and there can be others"),
    ("protected-mix-stays-mixed", "a change can consist of old and new protected files"),
    ("oracle-mix-stays-mixed", "a change can consist of old and new oracles"),
    ("layer-exception-narrower", "an exception is protected, and some files are none any more"),
    ("lockfiles.cargo.enabled-enable", "a lockfile that is on no list yet is judged for the first time"),
    ("powershell.gate_commands-case", "workflows tell upper case from lower"),
];

#[test]
fn collected_pairs_are_judged_by_their_effect() {
    let mut seen = [0; 4];
    for line in include_str!("policy_pairs.jsonl").lines() {
        let row: serde_json::Value = serde_json::from_str(line).unwrap();
        let text = |key: &str| row[key].as_str();
        let id = text("id").unwrap();
        let old = try_read(text("old").unwrap(), text("baseline"));
        let new = try_read(text("new").unwrap(), None);
        let kept = KEPT.iter().any(|(known, _)| *known == id);
        let expected = text("expected").unwrap();
        if expected == "refuse" {
            assert!(new.is_err(), "{id}");
            seen[0] += 1;
            continue;
        }
        let found = texts(&old.unwrap(), &new.unwrap());
        match expected {
            "loose" => assert!(!found.is_empty(), "{id}"),
            "inert-or-tighter" => assert_eq!(!found.is_empty(), kept, "{id}: {found:?}"),
            _ => {}
        }
        seen[["loose", "inert-or-tighter", "context-sensitive"].iter().position(|known| *known == expected).unwrap() + 1] += 1;
    }
    assert_eq!(seen, [10, 97, 33, 3]);
}

/// The same numbers in every run.
struct Random(u64);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((z ^ (z >> 31)) % n as u64) as usize
    }

    fn some<'a>(&mut self, pool: &[&'a str], most: usize) -> Vec<&'a str> {
        let mut out = Vec::new();
        for _ in 0..self.below(most + 1) {
            let entry = pool[self.below(pool.len())];
            if !out.contains(&entry) {
                out.push(entry);
            }
        }
        out
    }
}

type List = Vec<&'static str>;

#[derive(Clone)]
struct Layer {
    id: usize,
    langs: List,
    from: List,
    except: List,
    to: List,
    external: bool,
    dev: bool,
}

const GLOBS: [&str; 16] = [
    "**", "src/**", "src/*.py", "src/a*.py", "src/?.py", "src/sub/c.py", "lib/**", "lib/gen/**", "lib/*/*.py", "ui/**", "ui/view.py",
    "**/view.py", "web/*.ts", "web/**", "helper.py", "**/gen/*",
];
const GATES: [&str; 13] = [
    "deploy", "deploy prod", "deploy  prod", "Deploy prod", "deploy test", "ops/deploy", "cargo", "cargo test", "make fast", "bash",
    "ci/verify.sh", "npm run", "check",
];
const LANGS: [&str; 4] = ["python", "jsts", "shell", "powershell"];
const PROGRAMS: [&str; 10] = [
    "deploy prod", "deploy test", "deploy", "ops/deploy prod", "cargo test", "cargo clippy", "make fast test", "bash ci/verify.sh",
    "npm run test", "npm run lint",
];

#[derive(Clone)]
struct Draft {
    lists: [List; 9],
    layers: Vec<Layer>,
    limit: usize,
}

/// Name, entries to choose from and how many at most, for each of `Draft::lists`.
const LISTS: [(&str, &[&str], usize); 9] = [
    ("exclude_dirs", &["gen", "vendor", "lib", "sub"], 2),
    ("generated_globs", &GLOBS, 2),
    ("vendor_globs", &["./lib/**/", "vendor/**", "**/*.ts", "lib/gen/[a-d].py", "src/*"], 2),
    ("protected_globs", &["src/**", "SRC/**", "lib/**", "src/a.py", "ui/*"], 2),
    ("tests.integrity.oracle_globs", &["src/**", "Lib/**", "lib/**", "src/a.py", "ui/*"], 2),
    ("shell.gate_commands", &GATES, 3),
    ("powershell.gate_commands", &GATES, 3),
    ("languages", &LANGS, 4),
    ("cycles.gate", &LANGS, 3),
];
const LANGUAGE_LIST: usize = 7;

fn draw_layer(random: &mut Random, id: usize) -> Layer {
    let external = random.below(4) == 0;
    let full = |random: &mut Random, pool: &[&'static str], most| {
        let list = random.some(pool, most);
        if list.is_empty() { vec![pool[random.below(pool.len())]] } else { list }
    };
    Layer {
        id,
        langs: full(random, &LANGS[..2], 2),
        from: full(random, &GLOBS, 2),
        except: random.some(&GLOBS, 1),
        to: if external { full(random, &["requests", "react"], 2) } else { full(random, &GLOBS, 2) },
        external,
        dev: random.below(4) != 0,
    }
}

impl Draft {
    fn new(random: &mut Random) -> Self {
        let mut lists = LISTS.map(|(_, pool, most)| random.some(pool, most));
        // Most policies scan most languages, else there is little to compare.
        if random.below(4) != 0 {
            lists[LANGUAGE_LIST] = LANGS.to_vec();
        }
        let layers = (0..random.below(4)).map(|id| draw_layer(random, id)).collect();
        Self { lists, layers, limit: 3 + random.below(4) }
    }

    /// Mostly small steps, because they are the ones that are easy to miss.
    fn change(&mut self, random: &mut Random) {
        match random.below(12) {
            0 => self.limit = 3 + random.below(4),
            1 => {
                let id = 3 + random.below(4);
                self.layers.push(draw_layer(random, id));
            }
            2..=4 if !self.layers.is_empty() => {
                let at = random.below(self.layers.len());
                let new = draw_layer(random, self.layers[at].id);
                match random.below(7) {
                    0 => _ = self.layers.remove(at),
                    1 => self.layers[at].id += 10,
                    2 => self.layers[at].from = new.from,
                    3 => self.layers[at].except = new.except,
                    4 => (self.layers[at].to, self.layers[at].external) = (new.to, new.external),
                    5 => self.layers[at].dev = new.dev,
                    _ => self.layers[at].langs = new.langs,
                }
            }
            _ => {
                let at = random.below(self.lists.len());
                let (list, pool) = (&mut self.lists[at], LISTS[at].1);
                match random.below(3) {
                    0 if !list.is_empty() => _ = list.remove(random.below(list.len())),
                    1 if list.len() > 1 => list.rotate_left(1),
                    _ => {
                        let entry = pool[random.below(pool.len())];
                        if !list.contains(&entry) {
                            list.insert(random.below(list.len() + 1), entry);
                        }
                    }
                }
            }
        }
    }

    fn text(&self) -> String {
        let mut out = format!("schema = 2\nsize.fail_lines = {}\n", self.limit);
        let languages = if self.lists[LANGUAGE_LIST].is_empty() { &vec!["python"] } else { &self.lists[LANGUAGE_LIST] };
        for (i, (name, ..)) in LISTS.iter().enumerate() {
            out.push_str(&format!("{name} = {:?}\n", if i == LANGUAGE_LIST { languages } else { &self.lists[i] }));
        }
        let mut ids = BTreeSet::new();
        for layer in &self.layers {
            let langs: List = layer.langs.iter().filter(|lang| languages.contains(lang)).copied().collect();
            if langs.is_empty() || !ids.insert(layer.id) {
                continue;
            }
            let to = if layer.external { "to_external" } else { "to" };
            out.push_str(&format!(
                "[[layers.forbid]]\nid = \"r{}\"\nreason = \"x\"\nlangs = {langs:?}\nfrom = {:?}\nexcept_from = {:?}\n{to} = {:?}\ndev = {}\n",
                layer.id, layer.from, layer.except, layer.to, layer.dev
            ));
        }
        out
    }
}

struct Tree {
    facts: Vec<FileFacts>,
    sources: Sources,
}

fn read_tree<'a>(files: impl Iterator<Item = (&'a str, String)>) -> Tree {
    let (mut facts, mut sources) = (Vec::new(), Sources::new());
    for (path, text) in files {
        sources.insert(path.into(), text.clone().into_bytes());
        let Some((dialect, role)) = classify_source(path) else { continue };
        let mut data = text.into_bytes();
        let source = PaddedSource::from_vec(path, dialect, role, &mut data);
        facts.push(if dialect == LangDialect::Python2 { extract_python_v2(&source) } else { extract_cfamily(&source) }.unwrap());
    }
    Tree { facts, sources }
}

fn scan(rules: &Rules, tree: &Tree) -> Scan {
    let langs = rules.config.languages();
    let is_in = |f: &&FileFacts| langs.contains(crate::resolvers::language(f.dialect)) && rules.config.includes(&f.raw_path);
    reduce(tree.facts.iter().filter(is_in).cloned().collect(), &tree.sources, &rules.config, None).unwrap()
}

/// A stricter policy finds more on the target, and that can make up for something new. Most of these pairs have a change
/// that the old policy stops and the new one lets through, and the real numbers show it.
#[test]
fn no_stricter_policy_makes_room_in_silence() {
    // Two spellings of one set of letters. They are seldom, and an owner sees at once that they are the same.
    let is_kept = |id: &str| id.contains("-equivalent-");
    let (mut right, mut shown) = (0, 0);
    for line in include_str!("policy_room.jsonl").lines() {
        let row: serde_json::Value = serde_json::from_str(line).unwrap();
        let id = row["id"].as_str().unwrap();
        let rules = ["old", "new"].map(|key| try_read(row[key].as_str().unwrap(), None).unwrap());
        let is_silent = texts(&rules[0], &rules[1]).is_empty();
        let is_right = is_silent == (row["expected"] == "inert-or-tighter");
        assert_eq!(is_right, !is_kept(id), "{id}");
        right += usize::from(is_right);
        let Some(before) = row["before"].as_object() else { continue };
        let mut after = before.clone();
        after.extend(row["after"].as_object().unwrap().clone());
        // A number stands for as many plain lines.
        let text = |value: &serde_json::Value| value.as_str().map_or_else(|| "value = 1\n".repeat(value.as_u64().unwrap() as usize), String::from);
        let trees = [before, &after].map(|files| read_tree(files.iter().map(|(path, value)| (path.as_str(), text(value)))));
        let held = rules.each_ref().map(|rules| {
            let [before, after] = trees.each_ref().map(|tree| scan(rules, tree));
            let found = crate::law::totals::rises(&before, &after, rules).unwrap();
            found.into_iter().filter(Finding::hard).map(|f| f.anchor).collect::<Vec<_>>()
        });
        assert_eq!(serde_json::json!(held), row["held"], "{id}");
        shown += usize::from(!held[0].is_empty() && held[1].is_empty());
        // An import or an ignore that went away makes no room for one in another file, so there the new policy stops the
        // change too.
        let is_in_another_file = id.starts_with("layer-union-") || id.starts_with("debt-transfer-") && id.ends_with("-F401");
        let is_shown = !held[0].is_empty() && (held[1].is_empty() || is_in_another_file && held[0] == held[1]);
        assert!(is_silent || is_shown || is_kept(id), "{id}: {held:?}");
    }
    assert_eq!((right, shown), (102, 71));
}

fn tree() -> Tree {
    let bypasses = |end: &str| PROGRAMS.map(|program| format!("{program} {end}\n")).concat();
    let files = [
        ("src/a.py", "import helper\nimport lib.b\nimport requests\nimport ui.view\nimport lib.gen.d\n".to_owned()),
        ("src/ab.py", "from src.a import x\nimport vendor.v\n".to_owned()),
        ("src/sub/c.py", "from ui import view\nfrom lib.gen import d\nimport missing\n".to_owned()),
        ("helper.py", "import lib.b\n".to_owned()),
        ("lib/b.py", "import lib.gen.d\nx = 1\nx = 2\nx = 3\n".to_owned()),
        ("lib/gen/d.py", "import lib.b\n".to_owned()),
        ("ui/view.py", "import src.ab\n".to_owned()),
        ("vendor/v.py", "x = 1\n".to_owned()),
        ("vendor/requests.py", "x = 1\n".to_owned()),
        ("web/a.ts", "import { b } from './b';\nimport c from './gen/c';\nimport React from 'react';\n".to_owned()),
        ("web/b.ts", "import { a } from './a';\n".to_owned()),
        ("web/gen/c.ts", "export default 1;\n".to_owned()),
        ("ops/run.sh", bypasses("|| true")),
        ("ops/run.ps1", bypasses("-ErrorAction SilentlyContinue")),
    ];
    read_tree(files.into_iter())
}

fn workflow(without: Option<usize>) -> Sources {
    let steps = PROGRAMS.iter().enumerate().filter(|(i, _)| Some(*i) != without).map(|(_, program)| format!("      - run: {program}\n"));
    let text = format!("on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n{}", steps.collect::<String>());
    Sources::from([(".github/workflows/ci.yml".into(), text.into_bytes())])
}

/// Everything that a policy holds in the tree. It asks the parts of the program that judge code, not the comparison.
fn effect(rules: &Rules, tree: &Tree) -> BTreeSet<String> {
    let config = &rules.config;
    let scan = scan(rules, tree);
    let mut held = BTreeSet::new();
    let scripts = scan.scripts.iter().map(|f| (&f.path, f.facts.line_count));
    for (path, lines) in scan.files.iter().map(|f| (&f.raw_path, f.line_count)).chain(scripts) {
        held.insert(format!("scanned {path}"));
        if lines > config.size_fail_lines() {
            held.insert(format!("too long {path}"));
        }
    }
    held.extend(scan.resolution.layers.iter().flat_map(|(key, sites)| sites.iter().map(move |site| format!("import {}:{}", key.source, site.0))));
    let gated = rules.cycle_languages();
    for (name, package) in scan.resolution.packages.iter().filter(|(name, _)| gated.contains(name.split(':').next().unwrap())) {
        held.extend(package.components().into_iter().flatten().map(|module| format!("circle {name} {module}")));
    }
    for script in &scan.scripts {
        let hits = &script.facts.bypasses;
        held.extend(hits.iter().map(|hit| format!("bypass {}:{} {}", script.path, hit.line, hit.rule)));
        // A finding of one gate can make up for one of the same name.
        let pairs = hits.iter().flat_map(|a| hits.iter().filter(move |b| (&a.kind, &a.gate) != (&b.kind, &b.gate)).map(move |b| (a.line, b.line)));
        held.extend(pairs.map(|(a, b)| format!("apart {} {a} {b}", script.path)));
    }
    let paths: Vec<String> = tree.sources.keys().cloned().collect();
    let mut protected: Vec<String> = config.rules().iter().flat_map(|rule| rule.except_from.clone()).collect();
    protected.extend(entries(rules.settings.get("protected_globs")).into_iter().map(String::from));
    let oracles = rules.settings["tests"].get("integrity").and_then(|table| table.get("oracle_globs"));
    let oracles: Vec<String> = entries(oracles).into_iter().map(String::from).collect();
    for (name, globs) in [("protected", &protected), ("oracle", &oracles)] {
        let on_list: Vec<_> = paths.iter().map(|path| matches_security_glob(path, globs)).collect();
        for (i, a) in paths.iter().enumerate() {
            held.extend((0..i).filter(|&j| on_list[i] != on_list[j]).map(|j| format!("{name} alone {a} {}", paths[j])));
        }
    }
    held
}

/// Which commands of a workflow are missed when they are gone. This reads the gates of both lists together.
fn missed_steps(rules: &Rules) -> BTreeSet<String> {
    let config = &rules.config;
    let paths = vec![".github/workflows/ci.yml".to_owned()];
    let judge = GateEvalConfig {
        workflows: true,
        scripts_json: false,
        makefiles: false,
        config_slices: false,
        required_commands: &[],
        shell: &config.shell,
        powershell: &config.powershell,
        includes: &|_| true,
        base_paths: &paths,
        cand_paths: &paths,
        branches: None,
    };
    let touched = paths.iter().cloned().collect();
    let is_missed = |i: &usize| !evaluate_gate_configs(&workflow(None), &workflow(Some(*i)), &touched, &judge).findings.is_empty();
    (0..PROGRAMS.len()).filter(is_missed).map(|i| format!("step {}", PROGRAMS[i])).collect()
}

#[test]
fn no_random_pair_that_holds_less_is_missed() {
    let tree = tree();
    let mut random = Random(19);
    let mut steps = BTreeMap::<_, BTreeSet<String>>::new();
    let mut held = |draft: &Draft, rules: &Rules| {
        let mut held = effect(rules, &tree);
        let gates = (draft.lists[5].clone(), draft.lists[6].clone());
        held.extend(steps.entry(gates).or_insert_with(|| missed_steps(rules)).iter().cloned());
        held
    };
    let (mut weaker, mut kinds, mut silent, mut missed) = (0, BTreeMap::<String, usize>::new(), 0, Vec::new());
    for _ in 0..5000 {
        let old = Draft::new(&mut random);
        let mut new = old.clone();
        for _ in 0..=random.below(3) {
            new.change(&mut random);
        }
        let texts_of = [old.text(), new.text()];
        let [a, b] = [&texts_of[0], &texts_of[1]].map(|text| try_read(text, None).unwrap_or_else(|err| panic!("{text}: {err}")));
        let found = texts(&a, &b);
        let (before, after) = (held(&old, &a), held(&new, &b));
        let mut lost: Vec<_> = before.difference(&after).cloned().collect();
        // What only the new policy finds makes up for something that the old one stops.
        let lang = |item: &str| if item.contains(".py") { "python" } else if item.contains(".ts") { "jsts" } else if item.contains(".ps1") { "powershell" } else { "shell" };
        let makes_room = |item: &&String| match item.split(' ').next().unwrap() {
            "scanned" => a.config.languages().contains(lang(item)),
            "too" => before.contains(&item.replace("too long", "scanned")),
            _ => false,
        };
        lost.extend(after.difference(&before).filter(makes_room).map(|item| format!("room {item}")));
        silent += usize::from(found.is_empty());
        if lost.is_empty() {
            continue;
        }
        weaker += 1;
        for kind in lost.iter().map(|item| item.split(' ').next().unwrap()).collect::<BTreeSet<_>>() {
            *kinds.entry(kind.into()).or_default() += 1;
        }
        if found.is_empty() {
            missed.push(format!("{lost:?}\n{}\n{}", texts_of[0], texts_of[1]));
        }
    }
    assert!(missed.is_empty(), "{} missed, first:\n{}", missed.len(), missed[0]);
    // The judge must see enough of both sorts and of every kind, else the silence above proves nothing.
    println!("{weaker} hold less, {silent} are free, lost: {kinds:?}");
    assert!(weaker > 1000 && silent > 1000, "{weaker} {silent}");
    assert!(kinds.len() == 10 && kinds.values().all(|&n| n >= 20), "{kinds:?}");
}
