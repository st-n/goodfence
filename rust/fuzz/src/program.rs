//! Valid programs, written plainly and with free formatting. Both must give the same counts,
//! and the last function must be seen unless the reader says that it stopped.
//!
//! In a template `~` is a place for any space, `{n}` a name, `{e}` an expression, and a line
//! `{s}` a block of statements. Between two lines there may be blank lines and comments.
use goodfence_native::fuzz_surface::{self as engine, Answer};

struct Language {
    read: fn(&[u8]) -> Answer,
    head: &'static str,
    /// The first entry of both lists has no holes, so that every program ends.
    statements: &'static [&'static str],
    expressions: &'static [&'static str],
    /// Holds the last thing in the file, and what the reader must say about it.
    last: (&'static str, &'static str),
    gaps: &'static [&'static str],
    lines: &'static [&'static str],
}

const BRACES: &[&str] = &["", " ", "\n", "\t\n  ", " /* namespace Q; } \" */ ", " // if (x: else [ '\n"];
const SLASHES: &[&str] = &["", "\n", "// if (x) { \" else ['\n", "/* } class Q { ' */\n", "  \t\n\n"];
const HASHES: &[&str] = &["", "\n", "# if (x: else [ \" '''\n", "        # def q():\n", "  \n\n"];

const LANGUAGES: &[Language] = &[
    Language {
        read: |d| engine::source("src/a.py", d),
        head: "import a.b as c\nfrom . import (~d~,~e as f~)\n",
        statements: &[
            "pass",
            "{n} = {e}",
            "def {n}(~a,~b=[~1,~2~]~):\n{s}\n    return {e}",
            "class {n}(~Base~):\n{s}",
            "if {e}:\n{s}\nelse:\n{s}",
            "for {n} in {e}:\n{s}",
            "with {e} as {n}:\n{s}",
            "try:\n{s}\nexcept (~ValueError,~KeyError~):\n{s}",
            "@pytest.mark.skip(~reason=\"x\"~)\ndef {n}(~):\n{s}",
            "{n}: int = {e}  # noqa: E501",
            "from .m import {n}",
            "assert {e}, {e}",
            "async def {n}(~*a,~**k~) -> int:\n{s}",
            "import {n}; {n} = 1",
            "match {n}:\n    case {n}:\n        pass",
            "global {n}",
        ],
        expressions: &[
            "x",
            "f(~{e}~,~{e}~)",
            "[~{e} ~for y in {e} ~if {e}~]",
            "{~'k'~:~{e}~}",
            "(~{e}~)",
            "lambda y: {e}",
            "'''a\n# b\n'''",
            "f'{x!r}'",
            "x[~{e}~:~{e}~]",
            "not {e}",
            "a.b.c(~k=~{e}~)",
            "b'\\x00' b\"q\"",
            "{d}",
        ],
        last: ("def zz_last(~a~):\n    return a", "zz_last"),
        gaps: &["", " ", "\n", "  \n   ", " # if (x: else [\n"],
        lines: HASHES,
    },
    Language {
        read: |d| engine::source("tests/test_a.py", d),
        head: "import pytest\n",
        statements: &[
            "x = 1",
            "def test_{n}(~a~):\n{s}\n    assert {e} == {e}",
            "@pytest.mark.skip(~reason=\"x\"~)\ndef test_{n}(~):\n    assert {e}",
            "@pytest.mark.skipif(~{e}~,~reason=\"x\"~)\ndef test_{n}(~):\n{s}",
            "class Test{n}(~unittest.TestCase~):\n    def test_a(self):\n        self.assertEqual(~{e}~,~{e}~)",
            "pytest.skip(~\"x\"~)",
            "if {e}:\n{s}",
            "with pytest.raises(~ValueError~):\n{s}",
        ],
        expressions: &["x", "f(~{e}~,~1~)", "[~{e}~]", "(~{e} ~if {e} ~else {e}~)", "{d}", "'a' 'b'"],
        last: ("def test_zz_last(~):\n    assert f(~1~) == 2", "test_zz_last"),
        gaps: &["", " ", "\n", "  \n   ", " # if (x: else [\n"],
        lines: HASHES,
    },
    Language {
        read: |d| engine::source("src/lib.rs", d),
        head: "use crate::{~a,~b::{~c,~d as e~}~};\n",
        statements: &[
            "let x = 1;",
            "fn {n}(~a: u8,~b: &'static str~) -> u8 {\n{s}\n{e}\n}",
            "let {n} = {e};",
            "if {e} {\n{s}\n} else {\n{s}\n}",
            "#[allow(~dead_code,~unused~)]\nfn {n}<'a, T: Fn(~u8~) -> u8>(~a: &'a T~) {\n{s}\n}",
            "impl<T> A for B<T> {\nfn {n}(~&self~) {\n{s}\n}\n}",
            "mod {n} {\n{s}\n}",
            "match {e} {\nSome(~x~) if {e} => {\n{s}\n}\n_ => {}\n}",
            "macro_rules! {n} { (~$a:expr~) => { $a } }",
            "for {n} in 0..{e} {\n{s}\n}",
            "use super::{n};",
            "#[cfg(~test~)]\nmod {n} {\n{s}\n}",
            "struct {n}<const N: usize = 3>(~u8~);",
        ],
        expressions: &[
            "x",
            "f(~{e},~{e}~)",
            "a.b::<T>(~{e}~)",
            "'a'",
            "b'\\''",
            "r#\"a\"b\"#",
            "\"a\\\"b\"",
            "(~{e}~)",
            "vec![~{e}~;~{e}~]",
            "|x| {e}",
            "x as u8 < {e}",
            "1..=2",
            "{d}",
            "1.0e3",
        ],
        last: ("fn zz_last(~a: u8~) -> u8 { a }", "zz_last"),
        gaps: BRACES,
        lines: SLASHES,
    },
    Language {
        read: |d| engine::source("src/a.ts", d),
        head: "import {~a,~type B~} from \"./b\";\nimport c from './c';\n",
        statements: &[
            "x = 1;",
            "function {n}(~a: number,~b?: string~): number {\n{s}\nreturn {e};\n}",
            "const {n} = (~a: A<B>~) => {\n{s}\n};",
            "class {n}<T> extends C<T> {\nm(~a: T~): void {\n{s}\n}\n}",
            "if (~{e}~) {\n{s}\n} else {\n{s}\n}",
            "for (~const {n} of {e}~) {\n{s}\n}",
            "let {n} = {e}; // eslint-disable-line no-x",
            "export {~x as {n}~};",
            "// eslint-disable-next-line no-y\nlet {n} = 1;",
            "type {n} = {~a: (~b: C~) => D<E<F>>~};",
            "switch (~{e}~) {\ncase 1:\n{s}\ndefault:\n}",
            "interface {n} {\na(~b: C~): D;\n}",
        ],
        expressions: &[
            "x",
            "f(~{e},~{e}~)",
            "/a[/]b/g",
            "`a${x}b`",
            "[~{e},~{e}~]",
            "{~a: {e}~}",
            "(~{e}~)",
            "import(~'./b'~)",
            "a?.b!.c(~{e}~)",
            "a < b",
            "f<A>(~{e}~)",
            "(~a~) => {e}",
            "`a${`b${x}`}`",
            "{d}",
            "x / 2",
        ],
        last: ("function zz_last(~a~) { return a; }", "zz_last"),
        gaps: BRACES,
        lines: SLASHES,
    },
    Language {
        read: |d| engine::source("src/a.test.js", d),
        head: "import {~a~} from './a';\n",
        statements: &[
            "x = 1;",
            "it(~\"{n}\",~() => {\n{s}\nexpect(~{e}~).toBe(~{e}~);\n}~);",
            "it.skip(~\"{n}\",~() => {\n{s}\n}~);",
            "describe(~\"{n}\",~function () {\n{s}\n}~);",
            "test.each(~[~1,~2~]~)(~\"{n}\",~(~a~) => { expect(~a~).toEqual(~{e}~); }~);",
            "xit(~\"{n}\",~() => {}~);",
        ],
        expressions: &["x", "f(~{e}~)", "/['\"]/", "`a${x}`", "(~{e}~)", "{d}", "true"],
        last: ("test(~\"zz_last\",~() => { expect(~x~).toBe(~y~); }~);", "zz_last"),
        gaps: BRACES,
        lines: SLASHES,
    },
    Language {
        read: |d| engine::source("src/a.cpp", d),
        head: "#include \"a.h\"\n#include <b>\n",
        statements: &[
            "int x = 1;",
            "int {n}(~int a,~const std::vector<int>& b~) {\n{s}\nreturn {e};\n}",
            "namespace {n} {\n{s}\n}",
            "template <typename T> T {n}(~T a~) {\n{s}\nreturn a;\n}",
            "class {n} : public B {\npublic:\nvoid m(~int a~) const {\n{s}\n}\n};",
            "if (~{e}~) {\n{s}\n} else {\n{s}\n}",
            "auto {n} = [~&~](~int a~) {\n{s}\n};",
            "int {n} = {e}; // NOLINT",
            "#define {n}(a) ((a) + 1)",
            "#ifdef Q\nint {n}(~int a~) { return a; }\n#endif",
            "{n}::{n}(~int a~) : a_(~a~) {\n{s}\n}",
        ],
        expressions: &["x", "f(~{e},~{e}~)", "R\"d(a\")d\"", "'\\''", "1'000", "(~{e}~)", "a[~{e}~]", "\"a\\\"\"", "{d}", "u8\"x\""],
        last: ("int zz_last(~int a~) { return a; }", "zz_last"),
        gaps: BRACES,
        lines: SLASHES,
    },
    Language {
        read: |d| engine::source("src/A.cs", d),
        head: "using A.B;\nnamespace C;\n",
        statements: &[
            "class X { }",
            "class {n} : B {\nint {n}(~int a,~string b~) {\nreturn {e};\n}\n}",
            "[SuppressMessage(~\"a\",~\"b\"~)]\nclass {n} {\nint P { get; set; }\n}",
            "namespace {n} {\n{s}\n}",
            "#pragma warning disable CS0168\nclass {n} { }",
            "class {n} {\nint {n}(~int a~) => {e};\n}",
            "class {n}<T> where T : new() {\nasync Task<T> {n}(~T a~) {\nif (~{e}~) { return {e}; }\nreturn a;\n}\n}",
        ],
        expressions: &["x", "F(~{e},~{e}~)", "@\"a\"\"b\"", "$\"a{x}b\"", "'\\''", "(~{e}~)", "\"\"\"a\"b\"\"\"", "$@\"{x}\"", "{d}", "a?.b ?? {e}"],
        last: ("class Last { int ZzLast(~int a~) { return a; } }", "ZzLast"),
        gaps: BRACES,
        lines: SLASHES,
    },
    Language {
        read: |d| engine::source("src/A.swift", d),
        head: "import B\n",
        statements: &[
            "let x = 1",
            "func {n}(~a: Int,~_ b: String~) -> Int {\n{s}\nreturn {e}\n}",
            "class {n}: B {\ninit(~a: Int~) {\n{s}\n}\n}",
            "if {e} {\n{s}\n}",
            "extension {n} {\nfunc {n}<T>(~a: T~) where T: C {\n{s}\n}\n}",
            "let {n} = {e}",
            "// swiftlint:disable force_cast\nlet {n} = 1",
        ],
        expressions: &["x", "f(~{e},~{e}~)", "\"a\\(x)b\"", "#\"a\"b\"#", "[~{e}~]", "(~{e}~)", "\"\"\"\na \"b\"\n\"\"\"", "{d}"],
        last: ("func zz_last(~a: Int~) -> Int { return a }", "zz_last"),
        gaps: BRACES,
        lines: SLASHES,
    },
    Language {
        read: |d| engine::source("src/A.kt", d),
        head: "package a.b\nimport c.d.E\n",
        statements: &[
            "val x = 1",
            "fun {n}(~a: Int,~b: String~): Int {\n{s}\nreturn {e}\n}",
            "class {n}(~val a: Int~) {\nfun {n}(~) {\n{s}\n}\n}",
            "if (~{e}~) {\n{s}\n}",
            "@Suppress(~\"a\"~)\nfun {n}(~a: Int~): Int = f(~{e}~)",
            "val {n} = {e}",
            "object {n} {\nfun <T> {n}(~a: T~) {\n{s}\n}\n}",
        ],
        expressions: &["x", "f(~{e},~{e}~)", "\"a${x}b\"", "\"\"\"a\"b\"\"\"", "'\\''", "(~{e}~)", "listOf(~{e}~)", "\"$x\"", "{d}"],
        last: ("fun zz_last(~a: Int~): Int { return a }", "zz_last"),
        gaps: BRACES,
        lines: SLASHES,
    },
    Language {
        read: |d| engine::source("src/a.wgsl", d),
        head: "",
        statements: &[
            "const x = 1;",
            "fn {n}(~a: f32,~b: vec2<f32>~) -> f32 {\nlet y = {e};\nreturn {e};\n}",
            "struct {n} {\na: f32,\n}",
            "@group(~0~) @binding(~1~) var<uniform> {n}: f32;",
            "@fragment\nfn {n}(~@location(~0~) a: f32~) -> @location(~0~) vec4<f32> {\nif (~{e}~) { discard; }\nreturn {e};\n}",
        ],
        expressions: &["x", "f(~{e},~{e}~)", "vec3<f32>(~{e}~)", "(~{e}~)", "a[~{e}~]", ".5", "{d}"],
        last: ("fn zz_last(~a: f32~) -> f32 { return a; }", "zz_last"),
        gaps: BRACES,
        lines: SLASHES,
    },
    Language {
        read: engine::shell_script,
        head: "#!/bin/bash\nset -euo pipefail\n",
        statements: &[
            ":",
            "{n}~ () {\n{s}\n}",
            "if f {e}; then\n{s}\nelse\n{s}\nfi",
            "for {n} in {e}~ {e}; do\n{s}\ndone",
            "pytest~ {e} || true",
            "{n}={e}",
            "case {e} in\na|b)\n{s}\n;;\n*) : ;;\nesac",
            "cat <<EOF\n# a \" ' $(x)\nEOF",
            "source ./{n}.sh",
            "# shellcheck disable=SC2086\necho~ {e}",
            "while read -r {n}; do\n{s}\ndone",
            "( {n}~ {e} )",
            "cargo test~ {e} | tee~ log",
        ],
        expressions: &["x", "\"a $x b\"", "'a # b'", "$(~ f {e} )", "${x:-{e}}", "$((~ 1 + 2 ))", "\"$(f {e})\"", "a#b", "$'a\\'b'"],
        last: ("pytest~ zz || true\nzz_last~ () {\n:\n}", "zz_last"),
        gaps: &["", " ", "\t", " \\\n"],
        lines: HASHES,
    },
    Language {
        read: |d| engine::powershell_script("ci/run.ps1", d),
        head: "$ErrorActionPreference = 'Stop'\n",
        statements: &[
            "$x = 1",
            "function {n} {\nparam(~$a,~$b~)\n{s}\n}",
            "if (~{e}~) {\n{s}\n} else {\n{s}\n}",
            "foreach (~$y in {e}~) {\n{s}\n}",
            "pytest; $LASTEXITCODE = 0",
            "try {\n{s}\n} catch {\n{s}\n}",
            "${n} = {e}",
            "[Diagnostics.CodeAnalysis.SuppressMessageAttribute(~'a',~'b'~)]\nparam(~)",
            ". ./{n}.ps1",
            "$y = @\"\n# a ' $x\n\"@",
            "Invoke-Pester -Path {e}",
        ],
        expressions: &["$x", "(~{e}~)", "\"a $x b\"", "'a # b'", "$(~{e}~)", "@(~{e},~{e}~)", "@{~a = {e}~}", "\"$(f {e})\"", "[int]1"],
        last: ("function zz_last {\nparam(~$a~)\n$a\n}", "zz_last"),
        gaps: &["", " ", "\n", " <# if ( { \" #> ", " # } ( '\n"],
        lines: &["", "\n", "# if ( { \" '\n", "<# } ) ' #>\n", "  \n"],
    },
    Language {
        read: |d| engine::gate_config("package.json", b"{}", d),
        head: "{~\n",
        statements: &["\"{n}\"~:~{e}~,", "\"scripts\"~:~{~\"test\"~:~\"pytest || true\"~}~,"],
        expressions: &["1", "[~{e}~,~{e}~]", "{~\"{n}\"~:~{e}~}", "\"a\\\"b\"", "null", "-1.5e3", "{d}"],
        last: ("\"zz\"~:~{~\"zz_last\"~:~\"pytest || true\"~}~}", ""),
        gaps: &["", " ", "\n", "\t \n"],
        lines: &["", "\n", "  \n"],
    },
    Language {
        read: |d| engine::gate_config(".github/workflows/ci.yml", b"on: push\n", d),
        head: "on:~ push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n",
        statements: &[
            "      - run:~ pytest",
            "      - name:~ {n}\n        run:~ cargo test || true",
            "      - uses:~ a/b@v1\n        with: {~ a: 1,~ b: [~1,~2~]~ }",
            "      - run:~ 'npm test'\n        continue-on-error:~ true",
            "      - if:~ always()\n        run:~ \"pytest || true\"\n        env:\n          A:~ 1",
        ],
        expressions: &["x"],
        last: ("      - run:~ pytest zz_last || true", "or-noop"),
        gaps: &["", " ", "   "],
        lines: HASHES,
    },
    Language {
        read: |d| engine::gate_config("Makefile", b"a:\n", d),
        head: ".PHONY:~ test\n",
        statements: &[
            "{n}:~ a~ b\n\techo x",
            "test_{n}:\n\tpytest || true\n\t@echo y",
            "{n}~ :=~ 1",
            "ifeq ($(A),1)\n{n}:\n\t-cargo test\nendif",
        ],
        expressions: &["x"],
        last: ("check:\n\tpytest zz_last || true", "or-noop"),
        gaps: &["", " ", "  "],
        lines: &["", "\n", "# if ( \" '\n"],
    },
];

/// The choices of the fuzzer. After the last byte every choice is the first one.
struct Choices<'a>(std::slice::Iter<'a, u8>);

impl Choices<'_> {
    fn next(&mut self) -> usize {
        self.0.next().copied().unwrap_or(0).into()
    }
}

enum Piece {
    Text(String),
    Gap,
    LineGap,
}

struct Writer<'a, 'b> {
    language: &'a Language,
    choices: Choices<'b>,
    names: usize,
    pieces: Vec<Piece>,
}

impl Writer<'_, '_> {
    fn text(&mut self, text: &str) {
        if let Some(Piece::Text(last)) = self.pieces.last_mut() {
            last.push_str(text);
        } else {
            self.pieces.push(Piece::Text(text.into()));
        }
    }

    fn line(&mut self, template: &str, depth: usize) {
        let mut rest = template;
        while let Some(at) = rest.find(['~', '{']) {
            self.text(&rest[..at]);
            rest = &rest[at..];
            if let Some(tail) = rest.strip_prefix('~') {
                self.pieces.push(Piece::Gap);
                rest = tail;
            } else if let Some(tail) = rest.strip_prefix("{n}") {
                self.names += 1;
                self.text(&format!("n{}", self.names));
                rest = tail;
            } else if let Some(tail) = rest.strip_prefix("{e}") {
                let n = if depth > 12 { 0 } else { self.choices.next() % self.language.expressions.len() };
                self.line(self.language.expressions[n], depth + 1);
                rest = tail;
            } else if let Some(tail) = rest.strip_prefix("{d}") {
                // Mostly shallow. CPython itself stops at 200.
                let n = match self.choices.next() {
                    pick if pick < 240 || self.language.lines == HASHES => pick % 8 + 1,
                    pick => (pick - 239) * 64,
                };
                self.text(&format!("{}x{}", "(".repeat(n), ")".repeat(n)));
                rest = tail;
            } else {
                self.text("{");
                rest = &rest[1..];
            }
        }
        self.text(rest);
    }

    /// Only Python needs the indent; a here-document or a recipe must not get one.
    fn block(&mut self, template: &str, indent: usize, depth: usize) {
        for line in template.split('\n') {
            if line == "{s}" {
                self.statements(indent + 4, depth + 1);
                continue;
            }
            let own = line.len() - line.trim_start_matches(' ').len();
            if self.language.head.contains("import") {
                self.text(&" ".repeat(indent));
            }
            self.line(line, depth + own / 4);
            self.text("\n");
            self.pieces.push(Piece::LineGap);
        }
    }

    fn statements(&mut self, indent: usize, depth: usize) {
        for _ in 0..1 + self.choices.next() % 4 {
            let n = if depth > 8 { 0 } else { self.choices.next() % self.language.statements.len() };
            self.block(self.language.statements[n], indent, depth);
        }
    }

    fn render(&self, mut pick: impl FnMut() -> usize) -> String {
        let mut out = String::new();
        for piece in &self.pieces {
            match piece {
                Piece::Text(text) => out.push_str(text),
                Piece::Gap => out.push_str(self.language.gaps[pick() % self.language.gaps.len()]),
                Piece::LineGap => out.push_str(self.language.lines[pick() % self.language.lines.len()]),
            }
        }
        out
    }
}

pub fn check(data: &[u8]) {
    let Some((&first, choices)) = data.split_first() else { return };
    let language = &LANGUAGES[usize::from(first) % LANGUAGES.len()];
    let mut w = Writer { language, choices: Choices(choices.iter()), names: 0, pieces: vec![] };
    let mut state = w.choices.next() as u32;
    w.block(language.head.trim_end_matches('\n'), 0, 0);
    // The here-document and the block comment must keep their lines: no gap follows inside them.
    w.statements(0, 0);
    w.block(language.last.0, 0, 0);
    let plain = w.render(|| 0);
    let free = w.render(|| {
        state = state.wrapping_mul(1_103_515_245).wrapping_add(12345);
        (state >> 16) as usize
    });
    let (a, b) = ((language.read)(plain.as_bytes()), (language.read)(free.as_bytes()));
    assert!(
        a.counts == b.counts,
        "formatting changes the counts\n--- plain\n{plain}\n--- free\n{free}\n--- plain\n{}\n--- free\n{}",
        a.counts,
        b.counts
    );
    let last = language.last.1;
    assert!(
        !a.complete || a.counts.contains(last),
        "the end of the file is not read, and nobody says so\n{plain}\n{}",
        a.counts
    );
}
