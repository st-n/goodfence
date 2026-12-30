#![forbid(unsafe_code)]
//! Weakening in the files of its own of a Python tool, and in CI steps with a test command of a project.

use std::collections::BTreeSet;

use crate::{
    gate_configs::{GateEvalConfig, GateReport, RULE_BYPASS, RULE_REMOVED, evaluate_gate_configs},
    resolvers::Sources,
    shell::ScriptConfig,
};

/// Findings of a change from `before` to `after` as rule, file and symbol, and the notices.
fn judge(before: &[(&str, &str)], after: &[(&str, &str)]) -> (Vec<String>, Vec<String>) {
    judge_with(&[], before, after)
}

/// The same under a policy with these `gate_commands`.
fn judge_with(gate_commands: &[&str], before: &[(&str, &str)], after: &[(&str, &str)]) -> (Vec<String>, Vec<String>) {
    let files = |side: &[(&str, &str)]| -> Sources { side.iter().map(|(p, t)| ((*p).to_owned(), t.as_bytes().to_vec())).collect() };
    let (base, cand) = (files(before), files(after));
    let paths: BTreeSet<&String> = base.keys().chain(cand.keys()).collect();
    let touched: BTreeSet<String> = paths.into_iter().filter(|p| base.get(*p) != cand.get(*p)).cloned().collect();
    let (base_paths, cand_paths): (Vec<String>, Vec<String>) = (base.keys().cloned().collect(), cand.keys().cloned().collect());
    let sc = ScriptConfig { gate_commands: gate_commands.iter().map(|gate| (*gate).to_owned()).collect(), ..ScriptConfig::default() };
    let cfg = GateEvalConfig {
        workflows: true,
        scripts_json: true,
        makefiles: true,
        config_slices: true,
        required_commands: &[],
        shell: &sc,
        powershell: &sc,
        includes: &|_| true,
        base_paths: &base_paths,
        cand_paths: &cand_paths,
        branches: None,
    };
    let GateReport { findings, notices, .. } = evaluate_gate_configs(&base, &cand, &touched, &cfg);
    let mut found: Vec<String> = findings.iter().map(|f| format!("{} {} {}", f.rule, f.file, f.symbol)).collect();
    found.sort();
    (found, notices)
}

const CODE: (&str, &str) = ("app.py", "x = 1\n");
const CODE_EDITED: (&str, &str) = ("app.py", "x = 2\n");

fn mixed(path: &str) -> Vec<String> {
    vec![format!("goodfence-policy-mixed {path} linter-config-slice")]
}

#[test]
fn a_tool_file_of_its_own_is_watched_like_its_table() {
    let cases = [
        ("ruff.toml", "[lint]\nselect = [\"E\", \"F\"]\n", "[lint]\nselect = [\"E\"]\n"),
        (".ruff.toml", "[lint]\nselect = [\"F\"]\n", "[lint]\nselect = [\"F\"]\nignore = [\"F401\"]\n"),
        ("mypy.ini", "[mypy]\nstrict = True\n", "[mypy]\nstrict = False\n"),
        ("setup.cfg", "[mypy]\ndisallow_untyped_defs = True\n", "[mypy]\n"),
        ("setup.cfg", "[tool:pytest]\naddopts = --cov-fail-under=90\n", "[tool:pytest]\naddopts = --cov-fail-under=80\n"),
        ("setup.cfg", "[coverage:report]\nfail_under = 90\n", "[coverage:report]\nfail_under = 50\n"),
        (".coveragerc", "[report]\nfail_under = 90\n", "[report]\nfail_under = 50\n"),
        ("pkg/tox.ini", "[pytest]\naddopts = -W error\n", "[pytest]\naddopts =\n"),
    ];
    for (path, was, now) in cases {
        let (found, _) = judge(&[(path, was), CODE], &[(path, now), CODE_EDITED]);
        assert_eq!(found, mixed(path), "{path}: {was:?} -> {now:?}");
        let (alone, notices) = judge(&[(path, was), CODE], &[(path, now), CODE]);
        assert_eq!(alone, mixed(path), "{path}");
        assert_eq!(notices, Vec::<String>::new(), "{path}");
    }
}

#[test]
fn edits_that_leave_the_settings_of_a_tool_alone_pass() {
    let cases = [
        ("ruff.toml", "[lint]\nselect = [\"F\"]\n", "# why F only\n[lint]\nselect = [\"F\"]\n"),
        ("setup.cfg", "[metadata]\nversion = 1\n[mypy]\nstrict = True\n", "[metadata]\nversion = 2\n[mypy]\nstrict = True\n"),
        ("setup.cfg", "[flake8]\nmax-line-length = 100\n", "[flake8]\nmax-line-length = 120\n[options]\nzip_safe = False\n"),
        ("tox.ini", "[testenv]\ncommands = pytest\n", "[testenv]\ncommands = pytest -x\n"),
        ("mypy.ini", "[mypy]\nstrict = True\n", "; settings\n[mypy]\nstrict = True\n"),
        ("ruff.toml", "[lint]\n[lint.isort]\n", ""),
    ];
    for (path, was, now) in cases {
        let (found, notices) = judge(&[(path, was), CODE], &[(path, now), CODE_EDITED]);
        assert_eq!((found, notices), (vec![], vec![]), "{path}: {was:?} -> {now:?}");
    }
}

/// Tried with mypy, coverage and pytest: only pytest tells `FILTERWARNINGS` from `filterwarnings`.
#[test]
fn a_key_is_the_same_key_where_the_tool_sees_no_difference() {
    let cases = [
        ("mypy.ini", "mypy", "strict = True", true),
        ("setup.cfg", "mypy", "strict = True", true),
        (".coveragerc", "report", "fail_under = 90", true),
        ("tox.ini", "coverage:report", "fail_under = 90", true),
        ("pytest.ini", "pytest", "filterwarnings = error", false),
        ("setup.cfg", "tool:pytest", "filterwarnings = error", false),
    ];
    for (path, section, line, same) in cases {
        let (key, value) = line.split_once(' ').unwrap();
        let [was, now] = [key.to_owned(), key.to_uppercase()].map(|key| format!("[{section}]\n{key} {value}\n"));
        let (found, _) = judge(&[(path, &was), CODE], &[(path, &now), CODE_EDITED]);
        assert_eq!(found, if same { vec![] } else { mixed(path) }, "{path}: {now:?}");
    }
}

/// The finding on a file that a tool gets to through its own file.
fn behind(path: &str) -> Vec<String> {
    vec![format!("goodfence-policy-mixed {path} config-takeover")]
}

#[test]
fn settings_behind_a_link_or_a_named_file_are_watched() {
    let cases = [
        ("ruff.toml", "\0shared.toml", "shared.toml", "[lint]\nselect = [\"F\"]\n", "[lint]\nselect = []\n"),
        ("ruff.toml", "extend = \"conf/a.toml\"\n", "conf/a.toml", "[lint]\nselect = [\"F\"]\n", "[lint]\nselect = []\n"),
        ("mypy.ini", "\0shared.ini", "shared.ini", "[mypy]\nstrict = True\n", "[mypy]\nstrict = False\n"),
        (".coveragerc", "\0conf/cov.cfg", "conf/cov.cfg", "[report]\nfail_under = 90\n", "[report]\nfail_under = 50\n"),
        ("pkg/pyrightconfig.json", "{\"extends\": \"../all.json\"}", "all.json", "{\"strict\": [\"a\"]}", "{}"),
    ];
    for (own, leads, path, was, now) in cases {
        let (found, _) = judge(&[(own, leads), (path, was), CODE], &[(own, leads), (path, now), CODE_EDITED]);
        assert_eq!(found, behind(path), "{own} -> {path}");
        let (gone, _) = judge(&[(own, leads), (path, was), CODE], &[(own, leads), CODE]);
        assert_eq!(gone, behind(path), "{own} -> {path} is gone");
        let (nobody, _) = judge(&[(path, was), CODE], &[(path, now), CODE_EDITED]);
        assert_eq!(nobody, Vec::<String>::new(), "no tool reads {path}");
        if !path.ends_with(".json") {
            let noted = format!("# why\n{was}");
            let (found, _) = judge(&[(own, leads), (path, was), CODE], &[(own, leads), (path, &noted), CODE_EDITED]);
            assert_eq!(found, Vec::<String>::new(), "a comment in {path}");
        }
    }
}

#[test]
fn a_link_that_is_new_or_leads_somewhere_else_is_a_finding() {
    let own = ("ruff.toml", "[lint]\nselect = [\"F\"]\n");
    let shared = [("a.toml", own.1), ("b.toml", own.1)];
    let with = |link| [("ruff.toml", link), shared[0], shared[1], CODE];
    for (was, now) in [(own.1, "\0a.toml"), ("\0a.toml", "\0b.toml"), ("\0a.toml", "\0../a.toml"), ("\0a.toml", "\0/etc/a.toml")] {
        assert_eq!(judge(&with(was), &with(now)).0, mixed("ruff.toml"), "{was:?} -> {now:?}");
    }
    assert_eq!(judge(&[shared[0], CODE], &[shared[0], ("ruff.toml", "\0a.toml"), CODE]).0, mixed("ruff.toml"));
    assert_eq!(judge(&with("\0a.toml"), &with(own.1)).0, Vec::<String>::new(), "the file itself in place of the link");
    assert!(!crate::gate_configs::must_be_file("ruff.toml") && crate::gate_configs::must_be_file("pyproject.toml"));
}

/// Without its own file a tool goes on to `pyproject.toml`, also to one in a folder above.
#[test]
fn a_table_that_takes_over_from_a_deleted_file_is_compared_with_it() {
    let [strict, weak] = ["F", ""].map(|rules| format!("[project]\nname = \"a\"\n[tool.ruff.lint]\nselect = [\"{rules}\"]\n"));
    let bare = "[project]\nname = \"a\"\n";
    let own = "[lint]\nselect = [\"F\"]\n";
    for path in ["ruff.toml", "pkg/ruff.toml"] {
        let code = ("pkg/a.py", "x = 1\n");
        for before in [bare, &strict, &weak] {
            for (after, same) in [(&strict, true), (&weak, false)] {
                let (found, _) = judge(&[("pyproject.toml", before), (path, own), code], &[("pyproject.toml", after), code]);
                assert_eq!(found.iter().all(|f| f.contains(" pyproject.toml ")), same, "{path}: {before} -> {after}: {found:?}");
            }
        }
    }
}

#[test]
fn settings_that_move_from_the_table_to_a_file_of_the_tool_are_kept() {
    let table = ("pyproject.toml", "[project]\nname = \"a\"\n[tool.ruff.lint]\nselect = [\"F\"]\n");
    let bare = ("pyproject.toml", "[project]\nname = \"a\"\n");
    let (found, _) = judge(&[table, CODE], &[bare, ("ruff.toml", "[lint]\nselect = [\"F\"]\n"), CODE_EDITED]);
    assert_eq!(found, Vec::<String>::new());
    let (found, _) = judge(&[table, CODE], &[bare, ("ruff.toml", "[lint]\nselect = []\n"), CODE_EDITED]);
    assert!(found.iter().any(|f| f.contains("ruff.toml")), "{found:?}");
}

fn workflow(steps: &[&str]) -> String {
    let mut text = "on: [push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n".to_owned();
    for step in steps {
        text.push_str(&format!("      - {step}\n"));
    }
    text
}

const WF: &str = ".github/workflows/ci.yml";

#[test]
fn the_value_of_an_option_does_not_make_a_step_a_test() {
    for command in ["git -C test status", "docker --context test build .", "helm --namespace tests list"] {
        let before = workflow(&["run: make build", &format!("run: {command}")]);
        let (found, _) = judge(&[(WF, &before), CODE], &[(WF, &workflow(&["run: make build"])), CODE_EDITED]);
        assert_eq!(found, Vec::<String>::new(), "{command}");
    }
}

#[test]
fn a_step_with_a_test_command_of_its_own_is_missed_when_it_goes() {
    for command in ["node --test x.test.js", "./mvnw test", "mvn install", "mvn -B package", "npx playwright test", "python tests/run.py", "yarn test:unit", "npm run test:unit", "make race-test", "mvn verify -DskipTests"] {
        let kept = format!("run: {command}");
        let before = workflow(&["run: make build", &kept]);
        let after = workflow(&["run: make build"]);
        let (found, _) = judge(&[(WF, &before), CODE], &[(WF, &after), CODE_EDITED]);
        assert!(found.iter().any(|f| f.starts_with(RULE_REMOVED)), "{command}: {found:?}");
        for masked in [format!("run: {command} || true"), format!("continue-on-error: true\n        run: {command}")] {
            let after = workflow(&["run: make build", &masked]);
            let (found, _) = judge(&[(WF, &before), CODE], &[(WF, &after), CODE_EDITED]);
            assert!(found.iter().any(|f| f.starts_with(RULE_BYPASS)), "{masked}: {found:?}");
        }
    }
}

/// The gone tests of a Python test file that loses `name`, as the law reports them.
fn gone_tests(was: &str, now: &str) -> Vec<String> {
    use crate::{authority::Scan, facts_types::{FileFacts, FileRole, LangDialect}};
    let scan = |text: &str| {
        let mut scan = Scan::empty();
        scan.files.push(FileFacts {
            reach: Default::default(),
            names: Default::default(),
            raw_path: "tests/test_a.py".into(),
            content_sha256: String::new(),
            dialect: LangDialect::Python2,
            role: FileRole::Test,
            decode_mode: String::new(),
            line_count: 1,
            token_count: 1,
            bodies: vec![],
            imports: vec![],
            directives: vec![],
            errors: vec![],
            ignores: vec![],
            test_integrity: crate::authority::test_integrity::analyze_bytes("tests/test_a.py", text.as_bytes(), LangDialect::Python2),
        });
        scan
    };
    let tested = crate::law::tests::compare(&scan(was), &scan(now)).unwrap();
    tested.removed.iter().map(|f| format!("{} {}", f.rule, f.symbol)).collect()
}

#[test]
fn a_test_with_a_condition_that_is_deleted_is_a_removed_test() {
    let keep = "def test_keep():\n    assert 1\n";
    for condition in [
        "@pytest.mark.skipif(sys.platform != \"linux\", reason=\"x\")",
        "@unittest.skipUnless(sys.platform == \"linux\", \"x\")",
        "@unittest.skipIf(os.environ.get(\"CI\"), \"x\")",
    ] {
        let was = format!("import os, sys, pytest, unittest\n{keep}{condition}\ndef test_linux():\n    assert os.sep\n");
        let now = format!("import os, sys, pytest, unittest\n{keep}");
        assert_eq!(gone_tests(&was, &now), ["goodfence-test-removed tests/test_a.py::test_linux"], "{condition}");
    }
    let class = "import sys, unittest\n@unittest.skipUnless(sys.platform == \"linux\", \"x\")\nclass T(unittest.TestCase):\n    def test_x(self):\n        self.assertTrue(1)\n    def test_y(self):\n        self.assertTrue(2)\n";
    let thinner = class.replace("    def test_y(self):\n        self.assertTrue(2)\n", "");
    assert_eq!(gone_tests(class, &thinner), ["goodfence-test-removed tests/test_a.py::T.test_y"]);
}

#[test]
fn the_wrapper_of_maven_is_maven() {
    let [wrapper, maven] = ["run: ./mvnw -B package", "run: mvn -B package"].map(|step| workflow(&[step]));
    for (was, now) in [(&wrapper, &maven), (&maven, &wrapper)] {
        let (found, _) = judge(&[(WF, was), CODE], &[(WF, now), CODE_EDITED]);
        assert_eq!(found, Vec::<String>::new());
    }
}

#[test]
fn a_gate_of_the_policy_takes_no_test_command_and_is_found_under_its_own_name() {
    let removed = |gates: &[&str], was: &str, now: &str| {
        let [was, now] = [was, now].map(|command| workflow(&[&format!("run: {command}")]));
        let (found, _) = judge_with(gates, &[(WF, &was), CODE], &[(WF, &now), CODE_EDITED]);
        found.iter().any(|f| f.starts_with(RULE_REMOVED))
    };
    for gates in [&[][..], &["deploy"], &["deploy prod"]] {
        assert!(removed(gates, "ops/deploy test", "ops/deploy prod"), "{gates:?}");
        assert!(removed(gates, "ops/deploy prod --test", "ops/deploy prod"), "{gates:?}");
    }
    assert!(removed(&["deploy prod"], "ops/deploy prod", "make build"));
    assert!(removed(&["mvnw site"], "./mvnw site", "make build"));
}

#[test]
fn a_step_that_only_names_a_test_is_no_gate() {
    for command in ["echo test", "cd tests", "rm -rf tests", "docker build -t test .", "git tag test", "mkdir test", "node scripts/serve.js", "source tests/env.sh", "mvn install -DskipTests", "mvn -B package -P windows_64bit,install4j-win-amd64 -DskipTests", "mvn -B package -P${{ matrix.p }},x-${{ matrix.a }} -DskipTests", "mvn -Dmaven.test.skip=true package", "yarn add test-kit"] {
        let before = workflow(&["run: make build", &format!("run: {command}")]);
        let after = workflow(&["run: make build"]);
        for system in ["ubuntu-latest", "windows-latest"] {
            let [before, after] = [&before, &after].map(|text| text.replace("ubuntu-latest", system));
            let (found, _) = judge(&[(WF, &before), CODE], &[(WF, &after), CODE_EDITED]);
            assert_eq!(found, Vec::<String>::new(), "{command} on {system}");
        }
    }
}

/// A test command behind a comment runs in PowerShell if a lone carriage return ends the comment, and in no other shell.
#[test]
fn a_carriage_return_ends_a_comment_of_powershell_only() {
    let steps = |shell: &str, run: &str| format!("on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - shell: {shell}\n        run: \"{run}\"\n");
    for (shell, stays) in [("pwsh", true), ("bash", false)] {
        let (before, after) = (steps(shell, "cargo test"), steps(shell, "# ok\\rcargo test"));
        let (found, _) = judge(&[(".github/workflows/ci.yml", &before)], &[(".github/workflows/ci.yml", &after)]);
        assert_eq!(found.is_empty(), stays, "{shell}: {found:?}");
    }
}

type Files<'a> = &'a [(&'a str, &'a str)];

/// The files whose settings are a finding when `edits` come to `before`. An edit without text deletes the file.
fn mixed_files(before: Files<'_>, edits: Files<'_>) -> Vec<String> {
    let is_edited = |path: &str| edits.iter().any(|edit| edit.0 == path);
    let kept = before.iter().filter(|file| !is_edited(file.0)).chain(edits.iter().filter(|edit| !edit.1.is_empty()));
    let found = judge(before, &kept.copied().collect::<Vec<_>>()).0;
    found.iter().map(|f| f.split(' ').nth(1).unwrap().to_owned()).collect()
}

const TS: &str = r#"{"compilerOptions": {"strict": true}, "include": ["src", "test"], "exclude": ["src/old", "src/gen"]}"#;
const TS_FILES: Files<'_> = &[("tsconfig.json", TS), ("src/a.ts", "a\n"), ("src/b.js", "b\n")];

#[test]
fn each_change_of_tsconfig_lists_is_for_the_owner() {
    let edit = |from: &str, to: &str| TS.replace(from, to);
    let judge = |text: &str, also: Files<'_>| mixed_files(TS_FILES, &[&[("tsconfig.json", text), ("src/a.ts", "a2\n")], also].concat());
    let grown = edit(r#""test"]"#, r#""test", "demo"]"#);
    for changed in [
        edit(r#""test"]"#, r#""test", "bench/*.ts"]"#),
        edit(r#""src", "test""#, r#""demo", "test", "src""#),
        edit(r#", "src/gen""#, ""),
        edit(r#""src", "test""#, r#""src""#),
        edit(r#""src", "test""#, r#""src", "demo""#),
        edit(r#""src", "test""#, r#""src", "test", 1"#),
        edit(r#""include": ["src", "test"], "#, ""),
        edit("src/gen\"", "src/gen\", \"src/a.ts\""),
        edit("true}", r#"true, "noImplicitAny": false}"#),
        grown.replace("true}", "false}"),
        grown.replace(r#""exclude""#, r#""extends": "./loose.json", "exclude""#),
        grown.replace(r#""exclude""#, r#""files": [], "exclude""#),
    ] {
        assert_eq!(judge(&changed, &[]), ["tsconfig.json"], "{changed}");
    }
    let all = r#"{"compilerOptions": {"strict": true}}"#;
    let some = r#"{"compilerOptions": {"strict": true}, "include": ["src"]}"#;
    assert_eq!(mixed_files(&[("tsconfig.json", all)], &[("tsconfig.json", some)]), ["tsconfig.json"], "without a list all files count");
}

/// With `-F warnings` a lint that warns cannot be allowed in the code, and one that denies can. Nobody sees here how Cargo
/// is called.
#[test]
fn each_change_of_a_lint_level_is_for_the_owner() {
    let lints = "[workspace.lints.rust]\nunsafe_code = \"warn\"\nunused = { level = \"allow\", priority = -1 }\n";
    let more = format!("{lints}missing_docs = \"deny\"\n");
    let levels = [("\"warn\"", "\"deny\""), ("\"warn\"", "\"forbid\""), ("\"allow\"", "\"warn\""), ("\"warn\"", "\"allow\""), ("-1", "1"), ("\"warn\"", "\"force-warn\"")];
    for text in levels.map(|(from, to)| lints.replace(from, to)).iter().chain([&more]) {
        assert_eq!(mixed_files(&[("Cargo.toml", lints), ("a.rs", "a\n")], &[("Cargo.toml", text)]), ["Cargo.toml"], "{text}");
    }
}

#[test]
fn a_new_package_with_settings_is_for_the_owner() {
    let root = "[workspace]\nmembers = [\"crates/*\"]\n[workspace.lints.rust]\nunsafe_code = \"deny\"\n";
    let loose = root.replace("deny", "allow");
    let inherits = "[package]\nname = \"new\"\n[lints]\nworkspace = true\n";
    let ts = r#"{"extends": "../../tsconfig.json"}"#;
    let before: Files<'_> = &[
        ("Cargo.toml", root), ("crates/old/Cargo.toml", "[package]\nname = \"old\"\n"), ("crates/old/src/lib.rs", "a\n"),
        ("loose/Cargo.toml", &loose), ("tsconfig.json", TS), ("loose/tsconfig.json", "{}"), ("src/a.ts", "a\n"),
    ];
    let judge = |edits: Files<'_>| mixed_files(before, edits);
    let (cargo, tsconfig) = ("crates/new/Cargo.toml", "crates/new/tsconfig.json");
    let member = format!("{root}[workspace.dependencies]\nnew = {{ path = \"crates/new\" }}\n");
    // Dependency-only edits leave the lints slice unchanged.
    assert_eq!(judge(&[("Cargo.toml", &member)]), [""; 0]);
    let short = ts.replace(".json", "");
    assert_eq!(judge(&[(cargo, inherits), ("crates/new/src/lib.rs", "b\n"), ("Cargo.toml", &member)]), [cargo]);
    assert_eq!(judge(&[(tsconfig, ts), ("crates/new/a.ts", "b\n")]), [tsconfig]);
    assert_eq!(judge(&[(tsconfig, &short), ("crates/new/a.ts", "b\n")]), [tsconfig], "without the ending");
    let with = |text: &str| inherits.replace("[lints]", text);
    let own_rules = ts.replace('}', r#", "compilerOptions": {"strict": false}}"#);
    let own_paths = ts.replace('}', r#", "compilerOptions": {"paths": {"*": ["./any.d.ts"]}}}"#);
    let own_files = ts.replace('}', r#", "files": []}"#);
    let elsewhere = ts.replace("../../", "../../loose/");
    for (cheat, edits, found) in [
        ("another workspace", &[(cargo, &*with("workspace = \"../../loose\"\n[lints]"))][..], cargo),
        ("a workspace of its own", &[(cargo, &with("[workspace]\n[lints]"))], cargo),
        ("an own lint", &[(cargo, &format!("{inherits}[lints.rust]\nunsafe_code = \"allow\"\n"))], cargo),
        ("an existing package", &[("crates/old/Cargo.toml", inherits)], "crates/old/Cargo.toml"),
        ("moved code", &[(cargo, inherits), ("crates/new/src/lib.rs", "a\n"), ("crates/old/src/lib.rs", "")], cargo),
        ("an own rule", &[(tsconfig, &own_rules)], tsconfig),
        ("a file of just that name", &[(tsconfig, &short), ("tsconfig", "{}")], tsconfig),
        ("a source that is not there", &[(tsconfig, &short.replace("tsconfig", "tsconfig.base"))], tsconfig),
        ("own types for all imports", &[(tsconfig, &own_paths)], tsconfig),
        ("an own list of files", &[(tsconfig, &own_files)], tsconfig),
        ("another source", &[(tsconfig, &elsewhere)], tsconfig),
        ("an unknown option", &[(tsconfig, &ts.replace('}', r#", "x": 1}"#))], tsconfig),
        ("moved files", &[(tsconfig, ts), ("crates/new/a.ts", "a\n"), ("src/a.ts", "")], tsconfig),
    ] {
        assert_eq!(judge(edits), [found], "{cheat}");
    }
    assert_eq!(judge(&[(cargo, inherits), ("crates/new/clippy.toml", "msrv = \"1.0\"\n")]), [cargo, "crates/new/clippy.toml"]);
    let weaker = judge(&[(cargo, inherits), ("Cargo.toml", &loose)]);
    assert_eq!(weaker, ["Cargo.toml", cargo], "the settings above get looser too");
    let between = judge(&[(cargo, inherits), ("crates/Cargo.toml", &loose)]);
    assert_eq!(between, ["crates/Cargo.toml", cargo], "a looser workspace comes between");
}

#[test]
fn an_empty_eslint_file_cannot_replace_a_strict_one() {
    let strict = r#"{"rules": {"eqeqeq": "error"}}"#;
    for name in ["pkg/.eslintrc.json", "pkg/eslint.config.js"] {
        let before: Files<'_> = &[(name, strict), ("pkg/a.js", "a\n")];
        let empty = if name.ends_with("js") { "pkg/eslint.config.mjs" } else { "pkg/.eslintrc.js" };
        assert_eq!(mixed_files(before, &[(empty, "\n")]), [empty], "{name}");
        assert_eq!(mixed_files(before, &[(empty, "\n"), (name, "")]), [empty.to_owned(), name.to_owned()].into_iter().collect::<BTreeSet<_>>().into_iter().collect::<Vec<_>>(), "{name}");
    }
    let nested = mixed_files(&[(".eslintrc.json", strict)], &[("new/.eslintrc.json", r#"{"extends": "../.eslintrc.json"}"#)]);
    assert_eq!(nested, ["new/.eslintrc.json"], "its patterns would count from another folder");
}

#[test]
fn a_settings_file_of_another_spelling_is_judged_like_the_one_it_stands_for() {
    let ruff = ["[lint]\nselect = [\"F\"]\n", "[lint]\nselect = []\n"];
    let table = ["[tool.ruff.lint]\nselect = [\"F\"]\n", "[tool.ruff.lint]\nselect = []\n"];
    let lints = ["[lints.rust]\nunsafe_code = \"deny\"\n", "[lints.rust]\nunsafe_code = \"allow\"\n"];
    let mypy = ["[mypy]\nstrict = true\n", "[mypy]\nstrict = false\n"];
    let clippy = ["too-many-lines-threshold = 10\n", "too-many-lines-threshold = 90\n"];
    let strict = [r#"{"compilerOptions": {"strict": true}}"#, r#"{"compilerOptions": {"strict": false}}"#];
    let eslint = [r#"{"rules": {"eqeqeq": "error"}}"#, r#"{"rules": {"eqeqeq": "off"}}"#];
    let script = [r#"{"scripts": {"test": "vitest run"}}"#, r#"{"scripts": {"test": "true"}}"#];
    let make = ["test:\n\tpytest\n", "test:\n\ttrue\n"];
    let flags = ["[build]\nrustflags = [\"-Dwarnings\"]\n", "[build]\nrustflags = [\"-Awarnings\"]\n"];
    for (name, other, [before, after]) in [
        (".ruff.toml", ".RUFF.toml", ruff), ("pkg/ruff.toml", "pkg/Ruff.TOML", ruff), ("pyproject.toml", "PyProject.toml", table),
        ("Cargo.toml", "cargo.toml", lints), ("mypy.ini", "MyPy.ini", mypy), ("clippy.toml", "Clippy.toml", clippy),
        ("tsconfig.json", "TSConfig.json", strict), ("tsconfig.App.json", "TSConfig.App.json", strict),
        (".eslintrc.json", ".ESLintRC.json", eslint), ("package.json", "Package.json", script), ("Makefile", "MAKEFILE", make),
    ] {
        let both: Files<'_> = &[(name, before), (other, before), CODE];
        assert_eq!(mixed_files(both, &[(other, after), CODE_EDITED]), [other], "{other} is weaker");
        assert_eq!(mixed_files(both, &[(name, after), CODE_EDITED]), [name], "{name} is weaker");
        assert_eq!(mixed_files(&[(other, before), CODE], &[(other, after)]), [other], "{other} is alone");
        for (what, edits) in [("nobody touched them", &[CODE_EDITED][..]), ("the second is gone", &[(other, ""), CODE_EDITED])] {
            assert_eq!(mixed_files(both, edits), [""; 0], "{other}: {what}");
            assert_eq!(mixed_files(&[(name, before), (other, after), CODE], edits), [""; 0], "{other}, another text: {what}");
        }
    }
    let lints = ("Cargo.toml", "[lints.rust]\nunsafe_code = \"deny\"\n");
    assert_eq!(mixed_files(&[lints, (".cargo/Config.toml", flags[0])], &[(".cargo/Config.toml", flags[1])]), [".cargo/Config.toml"]);
    // Three spellings, and a new one that goes before a table.
    let three: Files<'_> = &[("ruff.toml", ruff[0]), ("RUFF.toml", ruff[0]), ("Ruff.toml", ruff[0])];
    assert_eq!(mixed_files(three, &[("RUFF.toml", ruff[1]), ("Ruff.toml", ruff[1])]), ["RUFF.toml", "Ruff.toml"]);
    assert_eq!(mixed_files(&[("pyproject.toml", table[0]), CODE], &[("Ruff.toml", ruff[1])]), ["Ruff.toml"]);
    // The right name with the same settings repairs it.
    assert_eq!(mixed_files(&[("Ruff.toml", ruff[0]), CODE], &[("Ruff.toml", ""), ("ruff.toml", ruff[0])]), [""; 0]);
    assert!(!crate::gate_configs::must_be_file(".RUFF.toml") && crate::gate_configs::must_be_file("PyProject.toml"));
}
