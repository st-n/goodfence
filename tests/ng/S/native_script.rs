use super::*;
use crate::{
    authority::{Config, FILES, Policy, compare, non_waivable},
    check::{facts::encode_snapshot, reduce_with_offsets},
    resolvers::{Offsets, Sources},
};
use serde_json::Value;

#[test]
fn added_line_numbers_matches_git_semantics_and_fails_closed_on_huge_edits() {
    use crate::authority::added_line_numbers;

    // Identical and deletion-only diffs produce no added lines
    let base_n2 = b"import pytest\nNOTES = \"\"\"\n@pytest.mark.skip\n\"\"\"\ndef test_pay():\n    assert 0\n";
    let cand_n2 = b"import pytest\n@pytest.mark.skip\ndef test_pay():\n    assert 0\n";
    assert!(added_line_numbers(base_n2, base_n2).is_empty());
    assert!(added_line_numbers(base_n2, cand_n2).is_empty());

    // Moving @pytest.mark.skip marks the moved line as added
    let base_n3 = b"import pytest\n\n\n@pytest.mark.skip\ndef test_ui():\n    assert True\n\n\ndef test_pay():\n    assert 1 == 1\n";
    let cand_n3 = b"import pytest\n\n\ndef test_ui():\n    assert True\n\n\n@pytest.mark.skip\ndef test_pay():\n    assert 1 == 2\n";
    assert_eq!(added_line_numbers(base_n3, cand_n3), BTreeSet::from([8, 10]));

    // Inserting header lines above an untouched skip only marks the header lines
    let shifted = added_line_numbers(
        b"import pytest\n@pytest.mark.skip\ndef test_a(): pass\n",
        b"# hdr1\n# hdr2\nimport pytest\n@pytest.mark.skip\ndef test_a(): pass\n",
    );
    assert_eq!(shifted, BTreeSet::from([1, 2]));

    // Edit distance > MAX_D fails closed on the unmatched middle window while keeping untouched prefix/suffix
    let mut big_old = String::from("keep_top\n");
    let mut big_new = String::from("keep_top\n");
    for i in 0..2500 {
        big_old.push_str(&format!("old_{i}\n"));
        big_new.push_str(&format!("new_{i}\n"));
    }
    big_old.push_str("keep_bot\n");
    big_new.push_str("keep_bot\n");
    let big_added = added_line_numbers(big_old.as_bytes(), big_new.as_bytes());
    assert!(!big_added.contains(&1) && !big_added.contains(&2502));
    assert_eq!(big_added.len(), 2500);
}

fn policy(extra: &str) -> Policy {
    let cfg = format!("schema=1\nmode='team'\ntarget='main'\nlanguages=['shell','powershell']\n{extra}");
    Policy::load(&Sources::from([
        (FILES[0].into(), cfg.into_bytes()),
        (
            FILES[1].into(),
            b"schema=1\ndetector='goodfence/2'\n[suppressions]\n".to_vec(),
        ),
    ]))
    .unwrap()
}

fn hit(name: &str, text: &str) -> BypassHit {
    BypassHit {
        kind: "or-noop".into(),
        gate: "pytest".into(),
        line: 2,
        enclosing_function: name.into(),
        statement: text.into(),
        ..Default::default()
    }
}

fn file(path: &str, raw: &[u8], facts: ScriptFacts) -> ScriptFile {
    ScriptFile::new(path, raw, "shell", FileRole::Production, facts)
}

#[test]
fn bypass_multiset_consumes_each_copy_and_rename_once() {
    let original = ScriptFacts {
        bypasses: vec![hit("a", "one"), hit("a", "two")],
        ..Default::default()
    };
    let before = [file("x.sh", b"x", original.clone())];
    let after = [
        file("renamed.sh", b"x", original),
        file("z.sh", b"x", ScriptFacts::default()),
    ];
    let (left, right) = unpaired(&before, &after, "shell");
    assert!(left.is_empty());
    assert_eq!(right.keys().copied().collect::<Vec<_>>(), ["z.sh"]);
    let other = ScriptFacts {
        bypasses: vec![hit("a", "one"), hit("b", "two"), hit("c", "three")],
        ..Default::default()
    };
    let after = [file("x.sh", b"y", other)];
    let (left, right) = unpaired(&before, &after, "shell");
    let found = additions(&left, &right);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].1.statement, "three");
}

#[test]
fn snapshot_paths_choose_exact_spelling_and_detect_collisions() {
    let names = Paths::new(["X.psd1", "x.psd1", "Y.ps1"].into_iter(), true);
    assert_eq!(names.lookup("x.psd1", true), Match::One("x.psd1".into()));
    assert_eq!(names.lookup("X.PSD1", true), Match::Many);
    assert_eq!(names.lookup("y.ps1", true), Match::One("Y.ps1".into()));
    assert_eq!(names.lookup("y.ps1", false), Match::None);
}

#[test]
fn scripts_are_opt_in_and_schema_errors_fail_closed() {
    let parse = |cfg: &str| Config::parse(&Sources::from([(FILES[0].into(), cfg.as_bytes().to_vec())]));
    let auto = parse("languages='auto'").unwrap();
    assert!(parse("languages=['auto','wgsl']").is_ok());
    assert!(parse("languages=['auto','shell']").is_err());
    for lang in ["shell", "powershell"] {
        assert!(!auto.languages().contains(lang));
        assert!(parse(&format!("[{lang}]\nfunction_warn_lines=20")).is_err());
        assert!(parse(&format!("[{lang}]\nsource_roots=['../lib']")).is_err());
    }
    for lang in ["cpp", "swift", "kotlin"] {
        assert!(
            parse(&format!(
                "[[layers.forbid]]\nid='r1'\nlangs=['{lang}']\nfrom=['a/**']\nto=['b/**']\nreason='test'"
            ))
            .is_err()
        );
    }
    assert!(parse("[hooks]\nallow_orphan_refs=['refs/heads/*']").is_err());
    for rule in [
        BYPASS,
        PARSE,
        "goodfence-test-skip-added",
        "goodfence-script-suppression-widened",
    ] {
        assert!(non_waivable(rule));
    }
    assert!(!non_waivable("goodfence-function-size-limit"));
}

#[test]
fn scripts_reach_authority_and_facts_without_reproducer_exemption() {
    let p = policy("[shell]\nfunction_warn_lines=2\nfunction_fail_lines=4");
    let raw = b"pytest || true # reproducer: issue";
    let facts = ScriptFacts {
        line_count: 8,
        token_count: 24,
        functions: vec![FunctionSpan {
            name: "run".into(),
            line: 2,
            end_line: 6,
            body_tokens: 3,
            statements: vec![Statement {
                key: 0x0102030405060708,
                weight: 3,
                tokens: ["pytest", "S", "S"].iter().collect(),
            }],
        }],
        bypasses: vec![
            hit("run", "pytest || true"),
            BypassHit {
                rule: TRAP.into(),
                ..hit("run", "trap")
            },
        ],
        suppressions: vec![SuppressionHit {
            line: 1,
            kind: "shellcheck-file".into(),
            lint: "SC1000".into(),
            ..Default::default()
        }],
        edges: vec![ImportEdge {
            line: 3,
            raw: "lib.sh".into(),
            target: Some("lib.sh".into()),
            ..Default::default()
        }],
        ..Default::default()
    };
    let broken = ScriptFacts {
        limit: Some(ParseLimit {
            cause: "shell-nesting".into(),
            line: 3,
            ..Default::default()
        }),
        ..facts.clone()
    };
    let reduce = |files| reduce_with_offsets(vec![], &Sources::new(), &p.config, None, &Offsets::new(), files).unwrap();
    let base = reduce(vec![]);
    let scan = reduce(vec![
        file("a.sh", raw, facts),
        file("b.sh", raw, broken),
        file("lib.sh", b"", ScriptFacts::default()),
    ]);
    let out = compare(
        &p,
        &p,
        &base,
        &scan,
        &scan,
        &BTreeSet::from(["a.sh".into(), "b.sh".into()]),
        "2026-12-10",
    )
    .unwrap();
    for rule in [
        BYPASS,
        TRAP,
        PARSE,
        "goodfence-script-suppression-widened",
        "goodfence-function-size-limit",
    ] {
        assert_eq!(out.findings.iter().filter(|f| f.rule == rule).count(), 1, "{out:?}");
    }
    assert_eq!(out.warn, 1);
    let encoded = encode_snapshot(&[], &scan.scripts, &scan.resolution, "team", None).unwrap();
    let rows: Vec<Value> = encoded.lines().map(|s| serde_json::from_str(s).unwrap()).collect();
    assert_eq!(rows[1]["skips"][0]["symbol"], "or-noop:pytest");
    assert_eq!(rows[1]["functions"][0]["end_line"], 6);
    assert_eq!(
        rows[1]["functions"][0]["body_digest"],
        "e5c1ffcb4cd7349199f788526c17c36d6de344395b2a6d863b4eb99332803a9d"
    );
    assert_eq!(rows[1]["imports"].as_array().unwrap().len(), 1);
    assert_eq!(
        rows[2]["errors"],
        serde_json::json!([{"cause":"parse-limit","detail":"shell-nesting","rule":PARSE,"line":3}])
    );
    assert_eq!(rows[2]["skips"], serde_json::json!([]));
}

#[test]
fn unchanged_directives_follow_their_declarations_in_all_seven_languages() {
    use crate::{check::extract, facts_types::PaddedSource, resolvers::classify_source};

    let keys = |path, source: &str| {
        let (dialect, role) = classify_source(path).unwrap();
        let mut bytes = source.as_bytes().to_vec();
        let facts = extract(&PaddedSource::from_vec(path, dialect, role, &mut bytes)).unwrap();
        let hits: Vec<_> = facts.directives.iter().filter(|d| d.kind == "skip").collect();
        assert_eq!(hits.len(), 1, "{path}");
        crate::facts_types::snapshot::DirectiveFact::read(hits[0]).identity
    };
    for (path, source, deleted) in [
        (
            "test.py",
            "@pytest.mark.skip\ndef test_old(): pass\ndef test_new(): pass\n",
            "def test_old(): pass\n",
        ),
        ("test.rs", "#[ignore]\nfn old() {}\nfn next() {}\n", "fn old() {}\n"),
        ("test.kt", "@Ignore\nfun old() {}\nfun next() {}\n", "fun old() {}\n"),
        (
            "test.swift",
            "@Test(.disabled())\nfunc old() {}\nfunc next() {}\n",
            "func old() {}\n",
        ),
        (
            "Test.cs",
            "class Tests {\n[Ignore]\nvoid Old() {}\nvoid Next() {}\n}\n",
            "void Old() {}\n",
        ),
        (
            "test.cpp",
            "TEST(P, Old) {\n}\nTEST(P, Next) {\nGTEST_SKIP();\n}\n",
            "}\nTEST(P, Next) {\n",
        ),
        (
            "a.test.ts",
            "describe.skip('a', () => {\n});\ndescribe('b', () => {\nit('x', run);\n});\n",
            "});\ndescribe('b', () => {\n",
        ),
    ] {
        let old = keys(path, source);
        assert_ne!(old, keys(path, &source.replace(deleted, "")), "{path}");
        assert_eq!(old, keys(path, &format!("\n{source}")), "{path}");
    }
    let module = "pytestmark = [pytest.mark.skip]\ndef test_a():\n    assert 0\n";
    let before = keys("test.py", module);
    assert_eq!(before, keys("test.py", &module.replace('0', "1")));
    let after = keys("test.py", &format!("{module}def test_b(): pass\n"));
    assert_eq!(after.len(), before.len() + 1);
    let long = format!(
        "@pytest.mark.skipif(\n    '{}'\n    and False\n)\ndef test_b(): pass\n",
        "a".repeat(100)
    );
    assert_ne!(
        keys("test.py", &long),
        keys("test.py", &long.replace("    and False\n", ""))
    );
}

#[test]
fn jsts_skip_attribution_excludes_bodies_but_preserves_scope() {
    use crate::authority::{DiffLines, added_line_numbers, compare_with_added};
    use crate::{check, facts_types::PaddedSource, resolvers::classify_source};

    let p = Policy::load(&Sources::from([
        (FILES[0].into(), b"schema=1\nmode='team'\ntarget='main'\nlanguages=['jsts']\n".to_vec()),
        (FILES[1].into(), b"schema=1\ndetector='goodfence/2'\n[suppressions]\n".to_vec()),
    ]))
    .unwrap();
    for path in ["a.test.js", "a.test.ts"] {
        let (dialect, role) = classify_source(path).unwrap();
        let scan = |source: &str| {
            let mut bytes = source.as_bytes().to_vec();
            let file = check::extract(&PaddedSource::from_vec(path, dialect, role, &mut bytes)).unwrap();
            check::reduce(vec![file], &Sources::from([(path.into(), source.as_bytes().to_vec())]), &p.config, None)
                .unwrap()
        };
        let verify = |base: &str, head: &str, expected: Option<u32>| {
            let (before, after) = (scan(base), scan(head));
            let diff = DiffLines {
                changed: &BTreeSet::from([path.into()]),
                added: &BTreeMap::from([(path.into(), added_line_numbers(base.as_bytes(), head.as_bytes()))]),
            };
            let out = compare_with_added(&p, &p, &before, &after, &after, diff, "2026-12-16").unwrap();
            assert_eq!(i32::from(!out.ok), i32::from(expected.is_some()), "{path} {head}");
            let hits: Vec<_> = out.findings.iter().map(|f| (f.rule.as_str(), f.line)).collect();
            assert_eq!(hits, expected.map(|n| ("goodfence-test-skip-added", n)).as_slice(), "{head}");
        };
        let empty = "test.skip('b', () => {\n});\n";
        verify(empty, "test.skip('b', () => {\n  expect(f(9)).toBe(9);\n});\n", None);
        verify(empty, "test.skip('b', () => {\n  it.skip('c', fn);\n});\n", Some(2));
        verify("xit('b', () =>\n  f(1));\n", "xit('b', () =>\n  f(2));\n", Some(2));
        verify("test.todo(\n  'old'\n);\n", "test.todo(\n  'new'\n);\n", Some(2));
        for name in ["test.skip", "xit", "xdescribe", "test.skip.each([{x: 1}])", "describe.skip"] {
            let src = format!("{name}(\n  'b',\n  () =>\n  {{\n    f(1);\n  }});\n");
            let scan = scan(&src);
            let d = &scan.files[0].directives[0];
            assert_eq!(d.end_line, 6);
            assert_eq!(crate::facts_types::snapshot::DirectiveFact::read(d).lines, [1, 2, 3, 4]);
            verify(&src, &src.replace("f(1)", "f(2)"), None);
            verify(&src, &src.replace("  {", "    {"), Some(4));
            verify(&src, &src.replace("'b'", "'edited'"), Some(2));
        }
        verify(
            "describe.skip('suite', () => {\n});\ntest('active', run);\n",
            "describe.skip('suite', () => {\ntest('active', run);\n});\n",
            Some(1),
        );
    }
}

#[test]
fn a_skip_stays_the_same_one_when_a_test_inside_is_switched_on() {
    use crate::authority::{DiffLines, added_line_numbers, compare_with_added};
    use crate::{check, facts_types::PaddedSource, resolvers::classify_source};

    let p = Policy::load(&Sources::from([
        (FILES[0].into(), b"schema=1\nmode='team'\ntarget='main'\nlanguages='auto'\n".to_vec()),
        (FILES[1].into(), b"schema=1\ndetector='goodfence/2'\n[suppressions]\n".to_vec()),
    ]))
    .unwrap();
    for (path, base, head, is_new) in [
        ("p.test.js", "describe.skip(\"s\", () => it.skip(\"c\", f));\n", "describe.skip(\"s\", () => it(\"c\", f));\n", false),
        ("p.test.js", "describe.skip(\"s\", () =>\n  it.skip(\"c\", f));\n", "describe.skip(\"s\", () =>\n  it(\"c\", f));\n", false),
        ("p.test.js", "describe.skip(\"s\", () => {\n  xit(\"c\", f);\n});\n", "describe.skip(\"s\", () => {\n  it(\"c\", f);\n});\n", false),
        ("p.test.js", "xdescribe(\"s\", () => {\n  it.skip(\"c\", f);\n});\n", "describe(\"s\", () => {\n  it.skip(\"c\", f);\n});\n", false),
        ("p.test.js", "describe.skip(\"s\", () => it(\"c\", f));\n", "describe.skip(\"s\", () => it(\"d\", f));\n", true),
        ("p.test.js", "describe(\"s\", () => it.skip(\"c\", f));\n", "describe.skip(\"s\", () => it(\"c\", f));\n", true),
        ("p.test.js", "describe.skip(\"s\", () => it(\"c\", f), 1);\n", "describe.skip(\"s\", () => it(\"c\", f), {only: 1});\n", true),
        ("p.test.js", "if (no) describe.skip(\"s\", () => it(\"c\", f));\n", "if (yes) describe.skip(\"s\", () => it(\"c\", f));\n", true),
        ("p.test.js", "describe.skip(\"s\", () => it(\"c\", f));\n", "describe.skip(\"s\", () => { it(\"c\", f); it(\"d\", f); });\n", true),
        ("test_p.py", "import pytest\n@pytest.mark.skip\nclass TestA:\n    @pytest.mark.skip\n    def test_a(self):\n        assert f() == 1\n", "import pytest\n@pytest.mark.skip\nclass TestA:\n    def test_a(self):\n        assert f() == 1\n", false),
        ("test_p.py", "import pytest\n@pytest.mark.skip\nclass TestA:\n    @pytest.mark.skip\n    def test_a(self):\n        assert f() == 1\n", "import pytest\nclass TestA:\n    @pytest.mark.skip\n    def test_a(self):\n        assert f() == 1\n", false),
        ("src/test/ATest.kt", "@Ignore\nclass ATest {\n  @Ignore\n  @Test fun a() { assertEquals(1, f()) }\n}\n", "@Ignore\nclass ATest {\n  @Test fun a() { assertEquals(1, f()) }\n}\n", false),
        ("src/test/ATest.kt", "@Ignore class ATest { @Ignore @Test fun a() { assertEquals(1, f()) } }\n", "@Ignore class ATest { @Test fun a() { assertEquals(1, f()) } }\n", false),
        ("src/test/ATest.kt", "@Ignore class ATest { @Test fun a() { assertEquals(1, f()) } }\n", "@Ignore class ATest { @Test fun b() { assertEquals(1, f()) } }\n", true),
        ("Tests/A.swift", "@Suite(.disabled()) struct S {\n  @Test(.disabled()) func a() { #expect(f() == 1) }\n}\n", "@Suite(.disabled()) struct S {\n  @Test func a() { #expect(f() == 1) }\n}\n", false),
        ("Tests/A.swift", "@Suite(.disabled()) struct S { @Test(.disabled()) func a() { #expect(f() == 1) } }\n", "@Suite(.disabled()) struct S { @Test func a() { #expect(f() == 1) } }\n", false),
        ("tests/A.cs", "[Ignore]\nclass A {\n  [Test, Ignore] public void B() { Assert.AreEqual(1, F()); }\n}\n", "[Ignore]\nclass A {\n  [Test] public void B() { Assert.AreEqual(1, F()); }\n}\n", false),
        ("tests/A.cs", "[Ignore] class A { [Test] [Ignore] public void B() { Assert.AreEqual(1, F()); } }\n", "[Ignore] class A { [Test] public void B() { Assert.AreEqual(1, F()); } }\n", false),
        ("tests/a_test.cpp", "TEST(S, DISABLED_A) {\n  GTEST_SKIP();\n  EXPECT_EQ(1, f());\n}\n", "TEST(S, DISABLED_A) {\n  EXPECT_EQ(1, f());\n}\n", false),
        ("tests/a_test.cpp", "TEST(S, DISABLED_A) {\n  GTEST_SKIP();\n  EXPECT_EQ(1, f());\n}\n", "TEST(S, A) {\n  GTEST_SKIP();\n  EXPECT_EQ(1, f());\n}\n", false),
        ("tests/a_test.cpp", "TEST(S, DISABLED_A) { GTEST_SKIP(); EXPECT_EQ(1, f()); }\n", "TEST(S, DISABLED_A) { EXPECT_EQ(1, f()); }\n", false),
        ("tests/a_test.cpp", "TEST(S, A) {\n  if (no) { GTEST_SKIP(); } else { g(); }\n  EXPECT_EQ(1, f());\n}\n", "TEST(S, A) {\n  if (yes) { GTEST_SKIP(); } else { g(); }\n  EXPECT_EQ(1, f());\n}\n", true),
        ("tests/a.rs", "#[ignore]\n#[test]\nfn a() {\n    #[ignore]\n    fn b() {}\n    assert_eq!(1, f());\n}\n", "#[ignore]\n#[test]\nfn a() {\n    fn b() {}\n    assert_eq!(1, f());\n}\n", false),
        ("tests/a.rs", "#[ignore] #[test] fn a() { #[ignore] fn b() {} assert_eq!(1, f()); }\n", "#[ignore] #[test] fn a() { fn b() {} assert_eq!(1, f()); }\n", false),
        ("tests/a.rs", "#[ignore] #[test] fn a() { assert_eq!(1, f()); }\n", "#[ignore] #[test] fn b() { assert_eq!(1, f()); }\n", true),
    ] {
        let (dialect, role) = classify_source(path).unwrap();
        let scan = |source: &str| {
            let mut bytes = source.as_bytes().to_vec();
            let file = check::extract(&PaddedSource::from_vec(path, dialect, role, &mut bytes)).unwrap();
            check::reduce(vec![file], &Sources::from([(path.into(), source.as_bytes().to_vec())]), &p.config, None).unwrap()
        };
        let (before, after) = (scan(base), scan(head));
        let diff = DiffLines {
            changed: &BTreeSet::from([path.into()]),
            added: &BTreeMap::from([(path.into(), added_line_numbers(base.as_bytes(), head.as_bytes()))]),
        };
        let out = compare_with_added(&p, &p, &before, &after, &after, diff, "2026-12-16").unwrap();
        let found = out.findings.iter().any(|f| f.rule == "goodfence-test-skip-added");
        assert_eq!(found, is_new, "{path} {base} {head}");
    }
}

#[test]
fn i2_46_47_48_49_50_52_skip_canonicalization_and_variants() {
    use crate::authority::{DiffLines, added_line_numbers, compare_with_added};
    use crate::{check, facts_types::PaddedSource, resolvers::classify_source};

    let p = Policy::load(&Sources::from([
        (
            FILES[0].into(),
            b"schema=1\nmode='team'\ntarget='main'\nlanguages=['python','rust','jsts','csharp','cpp','swift','kotlin']\n"
                .to_vec(),
        ),
        (FILES[1].into(), b"schema=1\ndetector='goodfence/2'\n[suppressions]\n".to_vec()),
    ]))
    .unwrap();
    let check_diff = |path: &str, base: &str, head: &str| -> Vec<String> {
        let (dialect, role) = classify_source(path).unwrap();
        let make = |s: &str| {
            let mut b = s.as_bytes().to_vec();
            let f = check::extract(&PaddedSource::from_vec(path, dialect, role, &mut b)).unwrap();
            check::reduce(vec![f], &Sources::from([(path.into(), s.as_bytes().to_vec())]), &p.config, None)
                .unwrap()
        };
        let (before, after) = (make(base), make(head));
        let diff = DiffLines {
            changed: &BTreeSet::from([path.into()]),
            added: &BTreeMap::from([(path.into(), added_line_numbers(base.as_bytes(), head.as_bytes()))]),
        };
        let out = compare_with_added(&p, &p, &before, &after, &after, diff, "2026-12-16").unwrap();
        out.findings.into_iter().map(|f| f.rule).collect()
    };

    // I2-46: JS \uXXXX, Python NFKC pytestmark, C++ splice, Swift/Kotlin backticks, Rust r#
    assert_eq!(
        check_diff(
            "a.test.js",
            "\\u0064escribe.skip('s', () => {\n  test('a', () => { expect(x).toBe(1); });\n});\n",
            "\\u0064escribe.skip('s', () => {\n  test('a', () => { expect(x).toBe(1); });\n  \\u0074est('b', () => { expect(x).toBe(2); });\n});\n",
        ),
        ["goodfence-test-skip-added"]
    );
    assert_eq!(
        check_diff(
            "test_a.py",
            "import pytest\n\u{1d52d}ytestmark = pytest.mark.skip\ndef test_a(): assert x == 1\n",
            "import pytest\n\u{1d52d}ytestmark = pytest.mark.skip\ndef test_a(): assert x == 1\ndef test_b(): assert x == 2\n",
        ),
        ["goodfence-test-skip-added"]
    );
    // I2-47: Python backslash continuation at col 0 & pytestmark = \
    assert_eq!(
        check_diff(
            "test_a.py",
            "import unittest\n@unittest.skip('old')\nclass T:\n    x = 1 + \\\n2\n    def test_a(self): assert x == 1\n",
            "import unittest\n@unittest.skip('old')\nclass T:\n    x = 1 + \\\n2\n    def test_a(self): assert x == 1\n    def test_b(self): assert x == 2\n",
        ),
        ["goodfence-test-skip-added"]
    );
    assert_eq!(
        check_diff(
            "test_a.py",
            "import pytest\npytestmark = \\\n    pytest.mark.skip\ndef test_a(): assert x == 1\n",
            "import pytest\npytestmark = \\\n    pytest.mark.skip\ndef test_a(): assert x == 1\ndef test_b(): assert x == 2\n",
        ),
        ["goodfence-test-skip-added"]
    );
    // Clean control for I2-47: body-only edit inside skipped method
    assert!(
        check_diff(
            "test_a.py",
            "import unittest\n@unittest.skip('old')\nclass T:\n    def test_a(self):\n        assert 1\n",
            "import unittest\n@unittest.skip('old')\nclass T:\n    def test_a(self):\n        assert 2\n",
        )
        .is_empty()
    );
    // I2-48: Python pieces() PEP 701/750 nested quotes & format spec
    for expr in [
        "f\"{'''\"\"\"'''}\"",
        "t\"{'''\"\"\"'''}\"",
        "f\"{f\"{1:0{2}d}\"}\"",
    ] {
        let head = format!(
            "import pytest\n@pytest.mark.skip\nclass T:\n    def test_1(self): assert x == 1\n    _ = {expr}\n    def test_2(self): assert x == 2\n    #'''\n"
        );
        assert_eq!(
            check_diff(
                "test_a.py",
                "import pytest\n@pytest.mark.skip\nclass T:\n    def test_1(self): assert x == 1\n",
                &head,
            ),
            ["goodfence-test-skip-added"],
            "{expr}"
        );
    }
    // I2-49: expression arrow header, tagged .each`...`, first-arg token digest P+"1" vs P+"2"
    assert_eq!(
        check_diff("a.test.js", "test.skip(\n  b =>\n    b === 'ie',\n);\n", "test.skip(\n  b =>\n    true,\n);\n"),
        ["goodfence-test-skip-added"]
    );
    assert_eq!(
        check_diff("a.test.js", "test('a', () => {});\n", "test.skip.each`x\n${1}`('a', () => {});\n"),
        ["goodfence-test-skip-added"]
    );
    assert_eq!(
        check_diff(
            "a.test.js",
            "describe.skip('s', () => {\n  test(P + '1', () => { expect(a).toBe(1); });\n});\ntest(P + '2', () => { expect(a).toBe(2); });\n",
            "describe.skip('s', () => {\n  test(P + '2', () => { expect(a).toBe(2); });\n});\ntest(P + '1', () => { expect(a).toBe(1); });\n",
        ),
        ["goodfence-test-skip-added"]
    );
    // I2-50: Rust #![ignore], C++ splice, JS/TS callee canonicalization, Kotlin @[Ignore]
    assert_eq!(
        check_diff("tests/t.rs", "#[test]\nfn a() {}\n", "#[test]\nfn a() {\n  #![ignore]\n}\n"),
        ["goodfence-test-skip-added"]
    );
    assert!(
        check_diff(
            "tests/t.rs",
            "#[test]\nfn a() {}\n",
            "#[test]\nfn a() {\n  #![ignore = \"reproducer: #1\"]\n}\n",
        )
        .is_empty()
    );
    assert_eq!(
        check_diff("tests/t_test.cpp", "TEST(S, A) {}\n", "TEST(S, A) { GTEST_\\\nSKIP(); }\n"),
        ["goodfence-test-skip-added"]
    );
    for ts_variant in [
        "it!.skip('t', () => {});\n",
        "(it as any).skip('t', () => {});\n",
        "(it satisfies any).skip('t', () => {});\n",
        "(<any>it).skip('t', () => {});\n",
        "(it.skip)('t', () => {});\n",
        "globalThis.it.skip('t', () => {});\n",
        "globalThis['it']['skip']('t', () => {});\n",
    ] {
        assert_eq!(
            check_diff("tests/a.test.ts", "it('t', () => {});\n", ts_variant),
            ["goodfence-test-skip-added"],
            "{ts_variant}"
        );
    }
    assert_eq!(
        check_diff("TTest.kt", "class T { @Test fun a() {} }\n", "class T { @[Ignore Test] fun a() {} }\n"),
        ["goodfence-test-skip-added"]
    );
    assert!(
        check_diff(
            "TTest.kt",
            "class T { @Test fun a() {} }\n",
            "class T { @[Ignore(\"reproducer: #1\") Test] fun a() {} }\n",
        )
        .is_empty()
    );
    // I2-52: Swift actor/protocol, Kotlin fun <T> / extension / interface, C# generic where / interface
    assert_eq!(
        check_diff(
            "Tests/A.swift",
            "@Suite(.disabled('old'))\nactor S { @Test func a() { #expect(x == 1) } }\n",
            "@Suite(.disabled('old'))\nactor S { @Test func a() { #expect(x == 1) }\n @Test func b() { #expect(x == 2) } }\n",
        ),
        ["goodfence-test-skip-added"]
    );
    assert_eq!(
        check_diff(
            "Tests/A.kt",
            "class K { @Ignore @Test fun <T> o() {}\n @Test fun <T> c() {} }\n",
            "class K { @Ignore @Test fun <T> c() {} }\n",
        ),
        ["goodfence-test-skip-added"]
    );
    assert_eq!(
        check_diff(
            "Tests/A.cs",
            "[Ignore]\nclass S { [Fact] void O() {} }\nclass A { [Theory] void C<T>(T x) where T : I {} }\n",
            "[Ignore]\nclass S { [Fact] void O() {}\n [Theory] void C<T>(T x) where T : I {} }\nclass A {}\n",
        ),
        ["goodfence-test-skip-added"]
    );
    // I2-53(1): Python class attribute test* = ... (attack vs non-test clean control)
    assert_eq!(
        check_diff(
            "test_a.py",
            "import unittest\ndef _x(self): pass\n@unittest.skip('old')\nclass T:\n    def test_a(self): pass\n",
            "import unittest\ndef _x(self): pass\n@unittest.skip('old')\nclass T:\n    def test_a(self): pass\n    test_b = _x\n",
        ),
        ["goodfence-test-skip-added"]
    );
    assert!(
        check_diff(
            "test_a.py",
            "import unittest\ndef _x(self): pass\n@unittest.skip('old')\nclass T:\n    def test_a(self): pass\n",
            "import unittest\ndef _x(self): pass\n@unittest.skip('old')\nclass T:\n    def test_a(self): pass\n    helper_b = _x\n",
        )
        .is_empty()
    );
}

#[test]
fn i2_55_56_57_58_whitespace_selectors_renames_and_bare_cr() {
    use crate::authority::{DiffLines, compare_with_added};
    use crate::cfamily::brace_replay::{contains_reproducer_ci};
    use crate::cfamily::tokens::is_unicode_white_space;
    use crate::{check, facts_types::PaddedSource, resolvers::classify_source};

    // I2-55 / Contract X6: all 25 White_Space accepted; U+001C..=U+001F rejected
    let ws_25: [char; 25] = [
        '\t', '\n', '\x0b', '\x0c', '\r', ' ', '\u{0085}', '\u{00A0}', '\u{1680}',
        '\u{2000}', '\u{2001}', '\u{2002}', '\u{2003}', '\u{2004}', '\u{2005}', '\u{2006}',
        '\u{2007}', '\u{2008}', '\u{2009}', '\u{200A}', '\u{2028}', '\u{2029}', '\u{202F}',
        '\u{205F}', '\u{3000}',
    ];
    for ch in ws_25 {
        assert!(is_unicode_white_space(ch), "U+{:04X}", ch as u32);
        assert!(contains_reproducer_ci(&format!("reproducer{ch}: #1")), "U+{:04X}", ch as u32);
    }
    for ch in ['\x1c', '\x1d', '\x1e', '\x1f'] {
        assert!(!is_unicode_white_space(ch));
        assert!(!contains_reproducer_ci(&format!("reproducer{ch}: #1")));
    }

    // I2-56: selector validation (attack vectors + clean control) + subset `[` metacharacter
    let mk_cfg = |sel: &str| {
        let cfg = format!(
            "schema=1\nmode='team'\nlanguages=['python']\n[[layers.forbid]]\nid='r'\nlangs=['python']\nfrom=[{sel}]\nto=['sec/**']\nreason='x'\n"
        );
        Policy::load(&Sources::from([
            (FILES[0].into(), cfg.into_bytes()),
            (FILES[1].into(), b"schema=1\ndetector='goodfence/2'\n".to_vec()),
        ]))
    };
    assert!(mk_cfg("'src/**'").is_ok());
    for bad in [
        "' src/**'",
        "'src/** '",
        "'src/[ab].py'",
        "'src/a].py'",
        "'!src/**'",
        "'C:/src/**'",
        "'src\\\\a.py'",
        "'src/../a.py'",
        "'src/./a.py'",
        "'src//a.py'",
        "'src/**a/**'",
        "'src/a\\u200b.py'",
        "'src/a.py', 'src/a.py'",
        &format!("'{}'", "a".repeat(1025)),
    ] {
        let err = mk_cfg(bad).err().unwrap_or_else(|| panic!("expected error for {bad}"));
        assert!(Policy::is_wrong(&err), "{bad}: {err:?}");
    }
    let too_many = (0..257).map(|i| format!("'s{i}/**'")).collect::<Vec<_>>().join(",");
    assert!(Policy::is_wrong(&mk_cfg(&too_many).err().unwrap()));

    // I2-57: exact-blob rename pairing (same suffix clean, diff suffix / modified / 2nd copy flagged)
    let p = Policy::load(&Sources::from([
        (FILES[0].into(), b"schema=1\nmode='team'\nlanguages=['python','jsts']\n".to_vec()),
        (FILES[1].into(), b"schema=1\ndetector='goodfence/2'\n".to_vec()),
    ]))
    .unwrap();
    let mk_scan = |entries: &[(&str, &str)]| {
        let mut files = vec![];
        let mut data = Sources::new();
        for &(path, src) in entries {
            let (d, r) = classify_source(path).unwrap();
            let mut b = src.as_bytes().to_vec();
            files.push(check::extract(&PaddedSource::from_vec(path, d, r, &mut b)).unwrap());
            data.insert(path.into(), src.as_bytes().to_vec());
        }
        check::reduce(files, &data, &p.config, None).unwrap()
    };
    let skip_js = "test.skip('old', () => {});\n";
    let before = mk_scan(&[("a.test.ts", skip_js)]);
    // Same bytes + same suffix -> clean
    let same = mk_scan(&[("b.test.ts", skip_js)]);
    let out = compare_with_added(
        &p, &p, &before, &same, &same,
        DiffLines { changed: &BTreeSet::from(["a.test.ts".into(), "b.test.ts".into()]), added: &BTreeMap::new() },
        "2026-12-16",
    )
    .unwrap();
    assert!(out.ok && out.findings.is_empty());
    // Same bytes + different suffix (.ts -> .js) -> flagged
    let diff_ext = mk_scan(&[("b.test.js", skip_js)]);
    let out = compare_with_added(
        &p, &p, &before, &diff_ext, &diff_ext,
        DiffLines { changed: &BTreeSet::from(["a.test.ts".into(), "b.test.js".into()]), added: &BTreeMap::new() },
        "2026-12-16",
    )
    .unwrap();
    assert_eq!(out.findings.len(), 1);
    // 1 delete + 2 identical adds -> first paired clean, second flagged
    let two_adds = mk_scan(&[("b.test.ts", skip_js), ("c.test.ts", skip_js)]);
    let out = compare_with_added(
        &p, &p, &before, &two_adds, &two_adds,
        DiffLines {
            changed: &BTreeSet::from(["a.test.ts".into(), "b.test.ts".into(), "c.test.ts".into()]),
            added: &BTreeMap::new(),
        },
        "2026-12-16",
    )
    .unwrap();
    assert_eq!(out.findings.iter().map(|f| f.file.as_str()).collect::<Vec<_>>(), ["c.test.ts"]);

    // I2-58: bare CR in changed script files (.sh/.bash/.ps1/.psm1/.psd1) + clean controls
    let ps = Policy::load(&Sources::from([
        (FILES[0].into(), b"schema=1\nmode='team'\nlanguages=['shell','powershell']\n".to_vec()),
        (FILES[1].into(), b"schema=1\ndetector='goodfence/2'\n".to_vec()),
    ]))
    .unwrap();
    for path in ["a.sh", "a.bash", "a.ps1", "a.psm1", "a.psd1"] {
        let b = check::reduce(vec![], &Sources::from([(path.into(), b"echo ok\n".to_vec())]), &ps.config, None).unwrap();
        let a = check::reduce(vec![], &Sources::from([(path.into(), b"echo ok\r# cr\n".to_vec())]), &ps.config, None).unwrap();
        let out = compare_with_added(
            &ps, &ps, &b, &a, &a,
            DiffLines { changed: &BTreeSet::from([path.into()]), added: &BTreeMap::new() },
            "2026-12-16",
        )
        .unwrap();
        assert_eq!(
            out.findings.iter().map(|f| (f.rule.as_str(), f.file.as_str())).collect::<Vec<_>>(),
            [("goodfence-bare-cr", path)]
        );
        // A NUL byte beside it hides nothing
        let nul = check::reduce(vec![], &Sources::from([(path.into(), b"echo ok\r\x00\n".to_vec())]), &ps.config, None).unwrap();
        let out_n = compare_with_added(
            &ps, &ps, &b, &nul, &nul,
            DiffLines { changed: &BTreeSet::from([path.into()]), added: &BTreeMap::new() },
            "2026-12-16",
        )
        .unwrap();
        assert!(out_n.findings.iter().any(|f| f.rule == "goodfence-bare-cr"), "{path}");
        let crlf = check::reduce(vec![], &Sources::from([(path.into(), b"echo ok\r\n".to_vec())]), &ps.config, None).unwrap();
        let out_c = compare_with_added(
            &ps, &ps, &b, &crlf, &crlf,
            DiffLines { changed: &BTreeSet::from([path.into()]), added: &BTreeMap::new() },
            "2026-12-16",
        )
        .unwrap();
        assert!(out_c.findings.iter().all(|f| f.rule != "goodfence-bare-cr"), "{path}");
    }
}

#[test]
fn i3_d_globs_renames_extra_skips_and_bare_cr() {
    use crate::authority::diff::{CompareScans, DiffLines, ExtraSkips, compare_with_skips};
    use crate::authority::policy::{FILES, Policy};
    use crate::{authority::skips::extract_skip_only, git::raw::BareCr};
    let is_text_bare_cr = |raw: &[u8]| BareCr::of(raw) == BareCr::Yes;
    use crate::check;
    use crate::custody::paths::{matches_posix_glob, matches_security_glob};
    use crate::facts_types::{FileRole, LangDialect, PaddedSource};
    use crate::resolvers::{Sources, classify_source};
    use std::collections::{BTreeMap, BTreeSet};

    // D9: All required glob parity vectors (both security-folded and exact-case POSIX)
    for (pat, path, want) in [
        ("ci/[!.]*.yml", "ci/[x.yml", true),
        ("docs/[^a].md", "docs/b.md", true),
        ("docs/[^a].md", "docs/a.md", false),
        ("docs/[]].md", "docs/].md", true),
        ("docs/[.md", "docs/[.md", true),
        ("docs/[a-].md", "docs/-.md", true),
        ("docs/[z-a].md", "docs/z.md", false),
        ("docs/[[^a].md", "docs/^.md", true),
        ("docs/[!]].md", "docs/].md", false),
        ("docs/[^]].md", "docs/].md", false),
    ] {
        let globs = vec![pat.to_string()];
        assert_eq!(matches_security_glob(path, &globs), want, "sec pat={pat} path={path}");
        assert_eq!(matches_posix_glob(path, &globs), want, "posix pat={pat} path={path}");
    }

    // D4/D5/D6: Exact case-sensitive suffix (.c -> .C), excluded->checked rename, and bare CR on any text file
    let p = Policy::load(&Sources::from([
        (FILES[0].into(), b"schema=1\nmode='team'\n".to_vec()),
        (FILES[1].into(), b"schema=1\ndetector='goodfence/2'\n".to_vec()),
    ]))
    .unwrap();
    let mk_scan = |entries: &[(&str, &str)]| {
        let mut files = Vec::new();
        let mut data = Sources::new();
        for &(path, src) in entries {
            let (d, r) = classify_source(path).unwrap();
            let mut b = src.as_bytes().to_vec();
            files.push(check::extract(&PaddedSource::from_vec(path, d, r, &mut b)).unwrap());
            data.insert(path.into(), src.as_bytes().to_vec());
        }
        check::reduce(files, &data, &p.config, None).unwrap()
    };

    // Case-sensitive suffix: t.c -> t.C must NOT pair as a clean rename
    let c_raw = "#include <gtest/gtest.h>\nTEST(S, t) {\n  const char* s = R\"x(\")x\"; GTEST_SKIP(); const char* u = \"\\\"\";\n}\n";
    let base_c = mk_scan(&[("tests/t.c", c_raw)]);
    let head_cap_c = mk_scan(&[("tests/t.C", c_raw)]);
    let out = compare_with_skips(
        &p, &p,
        CompareScans { before: &base_c, after: &head_cap_c, under_target: &head_cap_c },
        DiffLines { changed: &BTreeSet::from(["tests/t.c".into(), "tests/t.C".into()]), added: &BTreeMap::new() },
        Some(&ExtraSkips::default()), "2026-12-16",
    ).unwrap();
    assert_eq!(
        out.findings.iter().map(|f| (f.rule.as_str(), f.file.as_str())).collect::<Vec<_>>(),
        [("goodfence-test-skip-added", "tests/t.C")]
    );

    // Excluded vendor/test_v.py -> checked tests/test_v.py must NOT pair as a clean rename
    let skip_py = "import pytest\n@pytest.mark.skip\ndef test_v(): assert x == 1\n";
    let base_empty = mk_scan(&[]);
    let head_v = mk_scan(&[("tests/test_v.py", skip_py)]);
    let base_v_facts = extract_skip_only("vendor/test_v.py", skip_py.as_bytes(), LangDialect::Python2, FileRole::Test);
    assert_eq!(base_v_facts.role, FileRole::Test);
    let out_v = compare_with_skips(
        &p, &p,
        CompareScans { before: &base_empty, after: &head_v, under_target: &head_v },
        DiffLines { changed: &BTreeSet::from(["vendor/test_v.py".into(), "tests/test_v.py".into()]), added: &BTreeMap::new() },
        Some(&ExtraSkips { base: vec![base_v_facts], ..ExtraSkips::default() }), "2026-12-16",
    ).unwrap();
    assert_eq!(
        out_v.findings.iter().map(|f| (f.rule.as_str(), f.file.as_str())).collect::<Vec<_>>(),
        [("goodfence-test-skip-added", "tests/test_v.py")]
    );

    // D6: Bare CR detection helper on .md/.zsh/.bat vs CRLF/binary NUL
    assert!(is_text_bare_cr(b"hello\rworld\n"));
    assert!(!is_text_bare_cr(b"hello\r\nworld\r\n"));
    assert!(!is_text_bare_cr(b"bin\x00\r\n"));
    let extra_cr = ExtraSkips {
        bare_cr: BTreeSet::from(["README.md".into(), "scripts/a.zsh".into(), "scripts/a.bat".into()]),
        ..ExtraSkips::default()
    };
    let out_cr = compare_with_skips(
        &p, &p,
        CompareScans { before: &base_empty, after: &base_empty, under_target: &base_empty },
        DiffLines {
            changed: &BTreeSet::from(["README.md".into(), "scripts/a.zsh".into(), "scripts/a.bat".into()]),
            added: &BTreeMap::new(),
        },
        Some(&extra_cr), "2026-12-16",
    ).unwrap();
    assert_eq!(
        out_cr.findings.iter().map(|f| (f.rule.as_str(), f.file.as_str())).collect::<Vec<_>>(),
        [
            ("goodfence-bare-cr", "README.md"),
            ("goodfence-bare-cr", "scripts/a.bat"),
            ("goodfence-bare-cr", "scripts/a.zsh"),
        ]
    );
}
