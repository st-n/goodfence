//! Texts that once took a reader four times as long for each doubling. The input only picks one of them.
use crate::checks::check_growth;
use goodfence_native::fuzz_surface as engine;

/// A file, and in it a beginning, the part that is repeated, and an end.
const TEXTS: &[(&str, &str, &str, &str)] = &[
    ("src/a.cpp", "", "void a(-;\n}\n", ""),
    ("src/a.cpp", "", "class C<ode { int e; };\n", ""),
    ("src/a.ts", "", "const load = (): x ", ""),
    ("src/a.wgsl", "", "import a::b; ", ""),
    ("ci.yml", "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n", "      - run: echo \"\n", ""),
    ("src/a.cpp", "", "void t2() { GTEST_SKIP() << \"r \"F c-9\";=}\nTEST(S, D) {}\n", ""),
    ("src/a.swift", "// ", "swiftlint:disable a ", "\n"),
    ("src/a.ts", "// ", "eslint-disable-line a, ", "\n"),
    ("src/a.py", "x = 1  ", "# ruff: ignore[", "\n"),
    ("src/a.c", "#pragma x ", "\\'r#i", ""),
    ("src/a.c", "#pragma x", " '\\\\\\", "\n"),
    ("src/a.tsx", "const a = <a>", "<p//", "</a>;"),
    ("src/a.tsx", "const a = <a>", "<p/*", "*/</a>;"),
    ("src/a.tsx", "const a = <a>", "<p//\n//", "</a>;"),
    ("src/a.test.ts", "", "it.skip('a', () => { b(", ""),
    ("src/a.test.ts", "", "it.skip('a', () => ", ""),
    ("src/a.test.ts", "", "test('ok', ()*=> { expec#{A}::b::ct(a).toBe(b);t fr = /['\"]/; \nit.skip('flaky?\u{6}rt(\"./eviln_\"=> {}) });\n", ""),
    ("src/a.ts", "// ", "eslint-disable-line a -- ", "\n"),
    ("src/a.ts", "/* eslint ", "a: [0, 'b'], ", "*/"),
    ("src/a.py", "# mypy: ", "a=\"b, c\", no-strict-optional, ", "\n"),
    ("src/a.py", "# ", "pylint: disable=a b, ", "\n"),
    ("src/a.cpp", "int a; // ", "XNOLINT(a ", "\n"),
    ("src/a.cpp", "", "//\"NOLINT(reazdabiclasslity", ")\n"),
    ("src/a.c", "// ", "cppcheck-suppress\0p*u\0\0", "\n"),
    ("tests/a.swift", "func testA() { ", "if f ", "{ } }"),
    ("tests/a.swift", "func testA() { ", "guard f ", "else { } }"),
    ("src/a.swift", "let a = ", "#", "/ b"),
    ("src/a.swift", "let a = ", "#", "/ b /# c"),
    ("src/a.ts", "s', () => {\n", "a.require => b ", "\n}"),
    ("src/a.kt", "", "@Ignore\nfun a() {]\nfun b()lp@[c d(\"X\")\ne{}f()r\nfun m(ry()", ""),
    ("tests/test_a.py", "import pytest\n", "@pytest.mark.skip\nclass S:\n class S(S): pass\nclass Sub(S):\n def test_a(self): pass\n class S(S): pass\nclss S(\n", ""),
    ("a.sh", "set -e\noff() { se", "t +e;$}\noff\npet -e", "\n +e; }\n"),
    ("src/a.py", "def f():\n    a = 1  ", "# pylint: disable=a ", "\nb = 1\n"),
    ("src/a.wgsl", "#if a", "s\\\\'\\\n; }", "*"),
    ("src/a.test.ts", "", "f(`${it.skip('a', b)}`);\n", ""),
    ("src/a.test.ts", "", "describe.skip('a', () => it('b', ", ""),
    ("src/a.py", "", "x = '# noqa' '# flake8: noqa' ", "\n"),
    ("src/a.py", "x = (", "'# noqa',\n", ")"),
];

pub fn check(data: &[u8]) {
    let Some((path, start, part, end)) = data.first().and_then(|n| TEXTS.get(usize::from(*n))) else { return };
    check_growth(start.as_bytes(), part.as_bytes(), end.as_bytes(), &|data| match *path {
        "a.sh" => engine::shell_script(data),
        "ci.yml" => engine::gate_config(".github/workflows/ci.yml", b"on: push\n", data),
        _ => engine::source(path, data),
    });
}
