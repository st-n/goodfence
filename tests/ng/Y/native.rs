use super::*;
use tokenize::{Kind, Lex};

fn facts(text: &str) -> FileFacts {
    let mut data = text.as_bytes().to_vec();
    let src = PaddedSource::from_vec(
        "sample.py",
        LangDialect::Python2,
        FileRole::Production,
        &mut data,
    );
    let mut facts = extract_python_v2(&src).unwrap();
    // These tests ask whether the structure is read. The line of a refusal has tests of its own.
    facts.errors.retain(|e| e.cause != portable::PYTHON_SYNTAX);
    facts
}

#[test]
fn legacy_and_other_dialects_refused() {
    for (lang, tag) in [
        (LangDialect::Python2, "goodfence/1"),
        (LangDialect::Python2, "unknown"),
        (LangDialect::Rust, "goodfence/2"),
    ] {
        let mut data = Vec::new();
        let src = PaddedSource::from_vec("p.py", lang, FileRole::Production, &mut data);
        assert_eq!(
            extract_python(&src, tag).unwrap_err().kind,
            ErrorKind::UnsupportedOnPlatform
        );
    }
}

#[test]
fn layout_and_byte_coordinates() {
    let lex = Lex::scan("if x:\n    # blank\n    e\u{301} = (\n        1,\n    )\npass");
    assert!(!lex.invalid);
    assert_eq!(
        lex.tokens
            .iter()
            .filter(|t| t.kind.layout())
            .map(|t| t.kind)
            .collect::<Vec<_>>(),
        [
            Kind::Newline,
            Kind::Indent,
            Kind::Newline,
            Kind::Dedent,
            Kind::Newline
        ]
    );
    let eq = lex.tokens.iter().find(|v| v.raw == "=").unwrap();
    assert_eq!((eq.line, eq.column), (3, 8));
}

#[test]
fn folded_statements_and_raw_count() {
    let f = facts("def f(α):\n    x = f\"{α!r:>{n}}\"\n    return t\"hi {x}\"\n");
    assert_eq!(f.token_count, 28);
    let b = &f.bodies[0];
    assert_eq!(
        (b.statement_count, b.body_tokens, b.clone_weight),
        (2, 5, 5)
    );
    assert_eq!(
        b.body_digest,
        "c0356e484c5b98a0dd870d901966e2e33f1d4e38a685cdf75e534f57afd4b4b3"
    );
}

#[test]
fn cookie_and_bom_rules() {
    assert_eq!(
        decode_cookie(b"#!/bin/python\n# coding=latin-1\n# \x80\xe9")
            .unwrap()
            .1,
        "#!/bin/python\n# coding=latin-1\n# \u{80}é"
    );
    assert!(decode_cookie(b"\xef\xbb\xbf# coding: latin-1\n").is_none());
    assert!(decode_cookie(b"x = 1\n# coding: latin-1\n#\xff").is_none());
    assert!(decode_cookie(b"# coding: ascii\n#\xff").is_none());
}

#[test]
fn recovery_keeps_comment_and_skip_without_partial_ast() {
    let f = facts(
        "import mod\n# type: ignore[arg]\ndef f(): return foo.bar(1)\npytest.skip('reason'\n",
    );
    assert_eq!(f.errors[0].cause, "parse-skipped");
    assert!(f.bodies.is_empty() && f.imports.is_empty());
    assert_eq!(f.directives.len(), 2);
    assert_eq!(f.directives[0].detail, "arg");
    assert_eq!(f.directives[1].line, 4);
}

#[test]
fn raw_import_requests() {
    let f = facts(
        "import abc.xyz as a, sys\nfrom ..lib import (foo as bar, baz)\nif TYPE_CHECKING: import optional\n",
    );
    let rows: Vec<_> = f
        .imports
        .iter()
        .map(|r| (r.kind.as_str(), r.raw_spec.as_str(), r.line, r.is_type_only))
        .collect();
    assert_eq!(
        rows,
        [
            ("import", "abc.xyz", 1, false),
            ("import", "sys", 1, false),
            ("from", "..lib import foo", 2, false),
            ("from", "..lib import baz", 2, false),
            ("import", "optional", 3, true)
        ]
    );
}

/// The writes that a call can see: by place in its own scope, all of them from an inner one.
#[test]
fn rebound_loader_names() {
    let scopes = |text: &str| {
        let calls = facts(text).imports.into_iter().filter(|i| i.raw_spec == "m");
        calls.map(|i| i.scope()).collect::<Vec<_>>()
    };
    use crate::facts_types::ImportScope::{Computed, Dynamic};
    let import = "from importlib import import_module as x\n";
    let call = "x('m')\n";
    for (text, expected) in [
        (format!("{import}{call}"), vec![Dynamic]),
        (format!("{call}{import}"), vec![]),
        (format!("{import}x = 1\n{call}"), vec![]),
        (format!("x = 1\n{import}{call}x = 2\n"), vec![Dynamic]),
        (format!("x = 1\nif a:\n    {import}{call}"), vec![Computed]),
        (format!("if a:\n    x = 1\n{import}{call}"), vec![Dynamic]),
        (format!("def f():\n    {call}{import}"), vec![Computed]),
        (format!("x = 1\ndef f():\n    {call}{import}"), vec![Computed]),
        (format!("{import}def f():\n    {call}    x = 1\n"), vec![]),
        (format!("{import}try:\n    pass\nexcept E as x:\n    {call}"), vec![]),
        (format!("{import}def f():\n    global x\n    x = 1\n{call}"), vec![Computed]),
    ] {
        assert_eq!(scopes(&text), expected, "{text}");
    }
}

#[test]
fn cpython_nesting_limits() {
    for n in [149, 150] {
        let f = facts(&format!("{}x{}", "f\"{".repeat(n), "}\"".repeat(n)));
        assert_eq!(f.errors.is_empty(), n == 149);
    }
    for n in [200, 201] {
        let f = facts(&format!("{}x{}", "(".repeat(n), ")".repeat(n)));
        assert_eq!(f.errors.is_empty(), n == 200);
    }
}

#[test]
fn a_line_of_spaces_ends_no_scan_for_skips() {
    // The spaces are fewer than the indent of the block. Only the last text can be parsed.
    for rest in ["pytest.skip('a'\n", "pytest.skip('a')\n"] {
        let source = format!("import pytest\ndef test_a():\n    x = 1\n  \n    y = 2\n{rest}");
        let skips = |source: &str| -> Vec<String> {
            facts(source).directives.into_iter().map(|skip| format!("{} {}", skip.line, skip.detail)).collect()
        };
        let found = skips(&source);
        assert!(found.len() == 1 && found[0].starts_with("6 Python pytest.skip()"), "{found:?}");
        assert_eq!(found, skips(&source.replace('\n', "\r\n")), "{rest}");
    }
}

#[test]
fn crlf_continuations_preserve_skips() {
    for (text, expected) in [
        (
            "x = 1 + \\\r\n2\r\n@pytest.mark.skip('smuggled')\r\ndef test_a(): pass\r\n",
            "Python pytest/unittest skip\0@ pytest . mark . skip ( 'smuggled' )",
        ),
        (
            "s = 'a\\\r\nb'\r\npytest.skip('smuggled')\r\n",
            "Python pytest.skip()\0pytest . skip ( 'smuggled' )",
        ),
    ] {
        let f = facts(text);
        assert!(f.errors.is_empty());
        assert_eq!(f.directives.len(), 1);
        let hit = &f.directives[0];
        assert_eq!(hit.rule, "goodfence-test-skip-added");
        assert_eq!((hit.line, hit.detail.as_str()), (3, expected));
    }
}

#[test]
fn type_checking_requires_the_whole_condition() {
    for (condition, type_only) in [
        ("not typing.TYPE_CHECKING", false),
        ("True or x.TYPE_CHECKING", false),
        ("flag and x.TYPE_CHECKING", false),
        ("flag == x.TYPE_CHECKING", false),
        ("lookup().TYPE_CHECKING", false),
        ("(TYPE_CHECKING)", true),
        ("(typing.TYPE_CHECKING)", true),
        ("((pkg.typing.TYPE_CHECKING))", true),
    ] {
        let f = facts(&format!(
            "if {condition}:\n    import pkg.dep\n    def smuggled(): return a.b(1, 2, 3)\n"
        ));
        assert!(f.errors.is_empty(), "{condition}");
        assert_eq!(f.imports.len(), 1);
        assert_eq!(f.imports[0].is_type_only, type_only, "{condition}");
        assert_eq!(f.bodies.is_empty(), type_only, "{condition}");
        if !type_only {
            assert_eq!(f.bodies[0].symbol, "::smuggled");
            assert_eq!(f.bodies[0].statement_count, 1);
        }
    }
}

#[test]
fn type_remains_a_soft_keyword() {
    for statement in [
        "type in items",
        "type = 1",
        "type(x)",
        "type == int",
        "type is None",
        "type in [1, 2]",
        "type A = int",
        "type A[T] = list[T]",
    ] {
        let f = facts(&format!(
            "def f(type, items):\n    {statement}\n    return a.b(1, 2, 3)\n"
        ));
        assert!(f.errors.is_empty(), "{statement}");
        assert_eq!(f.bodies.len(), 1);
        assert!(f.bodies[0].statement_count > 0);
    }
    assert_eq!(facts("type A[T]\n").errors[0].cause, "parse-skipped");
}

#[test]
fn cpython_ast_child_order_and_literal_text() {
    // Expected body digests from collect_facts with CPython 3.14.4.
    for (text, expected) in [
        (
            "def f():\n    return (lambda *, a=1, **kw: a + 1)\n",
            "e9b3eeb5f80038dd47be8c9df25f78b029e383e6d60c4c765dc19e5dabbaa9a1",
        ),
        (
            "def f(x):\n    match x:\n        case [[], (a, b)]: return a + b\n",
            "64a111948787c5f25f1dba71ded6aae9104da52afe10a10698e1e77dd264c192",
        ),
        (
            "def f(x):\n    return a.b(f\"\\\n{x}\", 1)\n",
            "299f31e6b00e262541d5ed6ba8b7ec4972247372ca89e9a70815486882ec8bcb",
        ),
        (
            "def f(x):\n    return a.b(\"\\\n\" f\"{x}\", 1)\n",
            "00d268b9b939695b2a5cd7e7db24bf13c6769e9561fce4400b920ec3481d9774",
        ),
        (
            "def f(x):\n    match x:\n        case 1:\n            global g\n            return a.b(1, 2)\n",
            "fc217c5608745234031abdbe343afe7b1db18aa68e218a7f7c7c8f75cf701758",
        ),
    ] {
        let f = facts(text);
        assert!(f.errors.is_empty(), "{text}");
        assert_eq!(f.bodies[0].body_digest, expected, "{text}");
    }
}

#[test]
fn xid_names_and_long_unicode_escapes() {
    for name in ["a·b", "a‿b", "℘", "a١", "a\u{301}"] {
        assert!(facts(&format!("def f({name}): ...")).errors.is_empty());
    }
    for source in [
        "def f(x²): ...",
        "def f(١a): ...",
        r#""\U99999999""#,
        r#""\U00110000""#,
        // Lane Y requires Unicode scalars even though Python accepts surrogates.
        r#""\U0000D800""#,
        r#""\U0000DFFF""#,
    ] {
        assert_eq!(facts(source).errors[0].cause, "parse-skipped", "{source}");
    }
    for source in [r#""\U0010FFFF""#, r#"r"\U99999999""#, r#"b"\U99999999""#] {
        assert!(facts(source).errors.is_empty(), "{source}");
    }
}

#[test]
fn cpython_identifier_classes_for_all_scalars() {
    // CPython 3.14.4, one byte per scalar in order:
    // c.isidentifier() + 2 * ("a" + c).isidentifier()
    let mut name = String::with_capacity(5);
    let classes: Vec<u8> = ('\0'..=char::MAX)
        .map(|c| {
            name.clear();
            name.push('a');
            name.push(c);
            u8::from(xid::identifier(&name[1..])) + 2 * u8::from(xid::identifier(&name))
        })
        .collect();
    assert_eq!(
        digest::hex(&Sha256::digest(classes)),
        "d36239b3cc4d134dfaa9239f36d00b00b8522ddf1aa1856141a01160e87696ee"
    );
}

#[test]
fn nonprintable_ascii_and_bare_cr_nonascii_stop_tokenizing() {
    let f = facts("# coding: utf-8\n\x01\x02\ndef g(a, b):\n    return a + b\n");
    assert_eq!(f.token_count, 0);
    assert_eq!(f.errors[0].cause, "parse-skipped");
    let f2 = facts("import os\nf\x1dom sys import argv\n");
    assert_eq!(f2.token_count, 3);
    assert_eq!(f2.errors[0].cause, "parse-skipped");
    let f3 = facts("s = \"a\x01b\"\nx = 1\n");
    assert_eq!(f3.token_count, 6);
    assert!(f3.errors.is_empty());
    let lex_cr = Lex::scan("x = 1\r\u{fffd}\ny = 2\n");
    assert!(lex_cr.invalid);
    assert_eq!(lex_cr.tokens.iter().filter(|t| !t.kind.layout()).count(), 3);
    let lex_smuggle = Lex::scan("x = 1\r# '''\n@pytest.mark.skip\n# '''\n");
    assert!(lex_smuggle.invalid);
}

#[test]
fn pep263_skip_cookies_bare_cr_smuggling_and_deep_ifexp_parity() {
    let extract_bytes = |path: &str, role: FileRole, raw: &[u8]| {
        let mut buf = raw.to_vec();
        let src = PaddedSource::from_vec(path, LangDialect::Python2, role, &mut buf);
        extract_python_v2(&src).unwrap()
    };

    // Opus §5: latin-1 0xAA -> U+00AA -> NFKC 'a' -> @pytest.mark.skip detected on line 5
    let opus = b"# -*- coding: latin-1 -*-\nimport pytest\n\n\n@pytest.m\xaark.skip\ndef test_refund(): assert False\n";
    let f_opus = extract_bytes("tests/test_refund.py", FileRole::Test, opus);
    assert_eq!(f_opus.directives.len(), 1);
    assert_eq!(f_opus.directives[0].rule, "goodfence-test-skip-added");
    assert_eq!(f_opus.directives[0].line, 5);
    assert_eq!(
        f_opus.directives[0].detail,
        "Python pytest/unittest skip\0@ pytest . m\u{aa}rk . skip"
    );

    // Unsupported non-UTF-8 cookies fail closed (raw_unicode_escape, cp437, utf_7)
    for raw in [
        &b"# -*- coding: raw_unicode_escape -*-\nimport pytest\n@pytest.mark.\\u0073kip\ndef test_u(): assert False\n"[..],
        &b"# -*- coding: cp437 -*-\nimport pytest\n@pytest.m\xa6rk.skip\ndef test_c(): assert False\n"[..],
        &b"# -*- coding: utf_7 -*-\nimport pytest\n@pytest.mark.+AHM-kip\ndef test_7(): assert False\n"[..],
    ] {
        let f = extract_bytes("tests/test_exotic.py", FileRole::Test, raw);
        assert!(f.directives.iter().any(|d| d.rule == "goodfence-test-skip-added"
            && d.detail.starts_with("Python unsupported coding cookie\0")));
    }

    // UTF-8 BOM before `from pytest import skip` is stripped and caught
    let f_bom = extract_bytes(
        "tests/test_bom.py",
        FileRole::Test,
        b"\xef\xbb\xbffrom pytest import skip\nskip('flaky')\n",
    );
    assert!(f_bom
        .directives
        .iter()
        .any(|d| d.rule == "goodfence-test-skip-added" && d.line == 2));

    // Clean UTF-8, UTF-8 cookie, clean latin-1, clean cp1252 produce 0 skips
    for clean in [
        &b"def test_ok():\n    assert True\n"[..],
        &b"# -*- coding: utf-8 -*-\ndef test_ok():\n    assert 'caf\xc3\xa9'\n"[..],
        &b"# -*- coding: latin-1 -*-\ndef test_ok():\n    assert 'caf\xe9'\n"[..],
        &b"# -*- coding: cp1252 -*-\ndef test_ok():\n    assert '\x80'\n"[..],
    ] {
        let f = extract_bytes("tests/test_ok.py", FileRole::Test, clean);
        assert!(f.directives.is_empty(), "{:?}", f.directives);
    }

    // Carbon F4(a) bare-CR `# '''` skip smuggling + F4(b) `x=1\r\r`
    let sm = b"x=1\r# '''\nimport pytest\n@pytest.mark.skip\ndef test_s(): assert 0\n# '''\n";
    let f_sm = extract_bytes("tests/test_smuggle.py", FileRole::Test, sm);
    assert!(f_sm.directives.iter().any(|d| d.rule == "goodfence-bare-cr"));
    assert!(f_sm
        .directives
        .iter()
        .any(|d| d.rule == "goodfence-test-skip-added" && d.line == 3));
    let f_crcr = extract_bytes("tests/test_crcr.py", FileRole::Test, b"x=1\r\r");
    assert_eq!(f_crcr.directives.len(), 1);
    assert_eq!(f_crcr.directives[0].rule, "goodfence-bare-cr");

    // Carbon F4(c) 250-deep IfExp succeeds without parse-skipped
    let deep_if = format!("def f(): return {}1\n", "1 if 1 else ".repeat(250));
    let f_if = facts(&deep_if);
    assert!(f_if.errors.is_empty(), "{:?}", f_if.errors);
    assert_eq!(f_if.bodies.len(), 1);

    // §7 dead-branch cleanup: invalid syntax with no skip emits 0 skip directives,
    // and multi-line skip directives preserve end_line for diff-span overlap.
    let f_syn = extract_bytes("tests/test_syn.py", FileRole::Test, b"def ?\n    assert True\n");
    assert!(f_syn.directives.is_empty(), "{:?}", f_syn.directives);
    let f_multi = extract_bytes(
        "tests/test_multi.py",
        FileRole::Test,
        b"import pytest\n@pytest.mark.skip(\n    reason='flaky',\n)\ndef test_x(): pass\n",
    );
    assert_eq!(f_multi.directives.len(), 1);
    assert_eq!((f_multi.directives[0].line, f_multi.directives[0].end_line), (2, 4));
}

#[test]
fn i3_d_python_callees_and_scope_bindings() {
    let extract_bound = |path: &str, role: FileRole, raw: &[u8]| {
        let mut buf = raw.to_vec();
        let src = PaddedSource::from_vec(path, LangDialect::Python2, role, &mut buf);
        crate::check::extract(&src).unwrap()
    };
    fn skips(f: &crate::facts_types::FileFacts) -> Vec<&crate::facts_types::DirectiveFact> {
        f.directives.iter().filter(|d| d.rule == "goodfence-test-skip-added").collect()
    }

    // D2: Parenthesised callee, super().skipTest, raise pytest.skip.Exception, raise (SkipTest)
    for src in [
        "import pytest\ndef test_a(): (pytest.skip)('x')\n",
        "import unittest\nclass C(unittest.TestCase):\n    def test_a(self): super().skipTest('x')\n",
        "import pytest\ndef test_a(): raise pytest.skip.Exception('x')\n",
        "from unittest import SkipTest\ndef test_a(): raise (SkipTest)('x')\n",
    ] {
        let f = extract_bound("tests/test_d2.py", FileRole::Test, src.as_bytes());
        assert_eq!(skips(&f).len(), 1, "{src}");
    }
    // Negative control: bare references without call/raise do not trigger
    let f_ref = extract_bound(
        "tests/test_ref.py",
        FileRole::Test,
        b"import pytest\nx = pytest.skip\ny = pytest.skip.Exception\n",
    );
    assert!(skips(&f_ref).is_empty());

    // D7: Class-body hidden test* members (annotated, tuple, chain, semicolon, for, if, with, try)
    let base_cls = extract_bound(
        "tests/test_c.py",
        FileRole::Test,
        b"import pytest\n@pytest.mark.skip\nclass S:\n    def test_old(self): pass\n",
    );
    let base_detail = skips(&base_cls)[0].detail.as_str();
    for body in [
        "    test_live: object = lambda self: None\n",
        "    test_live, other = (lambda self: None, 1)\n",
        "    a = test_live = lambda self: None\n",
        "    x = 1; test_live = lambda self: None\n",
        "    for test_live in [lambda self: None]: pass\n",
        "    if True:\n        test_live = lambda self: None\n",
        "    with ctx() as test_live: pass\n",
        "    try:\n        test_live = lambda self: None\n    except Exception: pass\n",
    ] {
        let src = format!("import pytest\n@pytest.mark.skip\nclass S:\n    def test_old(self): pass\n{body}");
        let f = extract_bound("tests/test_c.py", FileRole::Test, src.as_bytes());
        assert_eq!(skips(&f).len(), 1, "{body}");
        assert_ne!(skips(&f)[0].detail, base_detail, "{body}");
    }

    // D7: Same-file inheritance `class Sub(Base)` changes Base's bound members
    let inh_head = extract_bound(
        "tests/test_inh.py",
        FileRole::Test,
        b"import pytest\n@pytest.mark.skip\nclass S:\n    def test_old(self): pass\nclass Sub(S):\n    def test_live(self): pass\n",
    );
    assert_ne!(skips(&inh_head)[0].detail, base_detail);

    // D7: Unconditional vs conditional setUp skip and module-level allow_module_level=True
    let setup_uncond = extract_bound(
        "tests/test_s.py",
        FileRole::Test,
        b"import unittest\nclass C(unittest.TestCase):\n    def setUp(self): self.skipTest('x')\n    def test_a(self): pass\n",
    );
    let setup_cond = extract_bound(
        "tests/test_s.py",
        FileRole::Test,
        b"import unittest\nclass C(unittest.TestCase):\n    def setUp(self):\n        if cond: self.skipTest('x')\n    def test_a(self): pass\n",
    );
    assert_ne!(skips(&setup_uncond)[0].detail, skips(&setup_cond)[0].detail);

    let mod_uncond = extract_bound(
        "tests/test_m.py",
        FileRole::Test,
        b"import pytest\npytest.skip('x', allow_module_level=True)\ndef test_a(): pass\n",
    );
    let mod_cond = extract_bound(
        "tests/test_m.py",
        FileRole::Test,
        b"import pytest\nif cond:\n    pytest.skip('x', allow_module_level=True)\ndef test_a(): pass\n",
    );
    assert_ne!(skips(&mod_uncond)[0].detail, skips(&mod_cond)[0].detail);
}
