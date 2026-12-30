use super::*;

const EXPORTED: u32 = CppOp::EXPORTED;
const COMPUTED: u32 = CppOp::COMPUTED;
const CONDITIONAL: u32 = CppOp::CONDITIONAL;
const REAL: &str = "#include \"real.h\"";
const SECRET: &str = "#include \"secret.h\"";
const SIBLINGS: [&str; 4] = ["else", "elif X", "elifdef X", "elifndef X"];

/// The text that the operation starts with, its form without `cpp-`, operand, flags and literal.
type Row<'a> = (&'a str, &'a str, &'a str, u32, Option<&'a str>);

/// The place of a row comes from a search in the text and not from the tokens.
fn check(text: &str, rows: &[Row<'_>]) {
    let (ops, errors) = scan(text, Dialect::Cpp);
    assert_eq!(errors, [], "{text:?}");
    assert_eq!(ops.len(), rows.len(), "{text:?} {ops:?}");
    for (op, &(mark, form, operand, flags, literal)) in ops.iter().zip(rows) {
        let before = &text[..text.find(mark).unwrap()];
        let delimiter = match literal {
            None => "none",
            Some(_) if operand.starts_with('<') => "angle",
            Some(_) => "quote",
        };
        assert_eq!(op.form.strip_prefix("cpp-"), Some(form), "{text:?}");
        assert_eq!(op.line as usize, 1 + before.matches('\n').count(), "{text:?}");
        assert_eq!(op.offset as usize, before.chars().count(), "{text:?}");
        let got = (op.delimiter, &*op.operand, op.flags, op.literal.as_deref());
        assert_eq!(got, (delimiter, operand, flags, literal), "{text:?}");
    }
}

/// The operands of a text with this one fault.
fn refused(text: &str, cause: &str, line: u32) -> Vec<String> {
    let (ops, errors) = scan(text, Dialect::Cpp);
    assert_eq!(errors.len(), 1, "{text:?}");
    assert_eq!((errors[0].cause, errors[0].line), (cause, Some(line)), "{text:?}");
    ops.into_iter().map(|op| op.operand).collect()
}

fn include(mark: &str) -> Row<'_> {
    (mark, "include", "\"real.h\"", 0, Some("real.h"))
}

fn module<'a>(name: &'a str, flags: u32) -> Row<'a> {
    ("import", "module-import", name, flags, None)
}

#[test]
fn an_include_is_found_through_splices_comments_and_digraphs() {
    for text in [
        "%:include \"real.h\"", "#inc\\\nlude \"real.h\"", "#include \"re\\\nal.h\"", "\x0c#include \"real.h\"",
        "# /*x*/ include /*y*/ \"real.h\"", "#include\"real.h\"", "/*x*\\\n/ #include \"real.h\"",
        "%\\\n:include \"real.h\"", "\x0b%: /*a*/include \"real.h\"", "#incl\\ \nude \"real.h\"",
        "#i\\\t\nnclude \"real.h\"", "#in\\\x0b\nclude \"real.h\"", "#i\\\nncl\\\nude \"real.h\"",
        "#include \"real.\\ \nh\"", "\\\n#include \"real.h\"", "/\\\n*comment*/#include \"real.h\"",
        "#/*\n*/include /*\n*/ \"real.h\"", "// π\n#include \"real.h\"", "#line 10000 \"fake\"\n#include \"real.h\"",
    ] {
        let mark = ["%:", "%\\", "#include", "#"].into_iter().find(|mark| text.contains(mark)).unwrap();
        let mark = if text.contains("#line") { REAL } else { mark };
        check(text, &[include(mark)]);
    }
    for space in "\u{85}\u{a0}\u{1680}\u{180e}\u{2000}\u{200a}\u{2028}\u{2029}\u{202f}\u{205f}\u{3000}\u{feff}".chars() {
        check(&format!(" {space}{REAL}"), &[include("#")]);
        check(&format!("{space}%:include{space}\"real.h\""), &[include("%:")]);
        check(&format!("x{space}{REAL}"), &[]);
    }
}

#[test]
fn text_that_no_compiler_reads_as_an_include_gives_none() {
    for opaque in [
        "// #include \"fake\"", "/*\n#include <fake>\n*/", "/\\\n/ #include <fake>", "/* #include <bad> *\\ \n/",
        "const char* a = \"#include <bad>\";", "\"\\\" //\"\n", r"char x = '\'';", "int n = 1'234'567;",
        "auto n=0x1'abcP+12;", "auto n=.1'2e-3;", "0x1p+5R\"not_a_raw\"", "\"unclosed", "'unclosed",
        "u8\"escaped \\\" quote\"", "L'\"'", "u\"\\\n#include <fake>\"", "R\"(\n#include <fake>\n)\"",
        "u8R\"tag()other\"\n#include <fake>\n)tag\"", "UR\"d()d\\\n\"\n#include <fake>\n)d\"", "LR\"x(\" /* )x\"",
        "uR\"abcdefghijklmnop(\n#include <fake>\n)abcdefghijklmnop\"", "u\\\n8R\"*( //\n#include <bad>\n)*\"",
        "R\\\n\"d(\" /*\n)d\";", "éR\"ordinary\"", r#"\u0041R"ordinary""#, "nameR\"ordinary\"",
        "x /* \n */ #include <bad>", "x\\\n#include <bad>", "#define H(x) \\\n #include <fake>",
        "#define T R\"(\n#include <bad>\n)\"", "#includeé <bad>", "#include\\u00AA <bad>", "#include_more \"fake\"",
        "#include\\U00000061 <bad>", "#include\\u{61} <bad>", "#include\\u{0\\\n061} <bad>",
        "#include\\N{LATIN\\\n LETTER A} <bad>", "#includex <bad>", "##include <x>", "%:\\\n%:include <x>",
        "#\\\n#include <x>", "x%:include <x>", "#inc/*c*/lude <x>", "// comment \\\x0c\n#include <x>",
        "#define probe __has_include( <a/*b.h> ) */", "#define MACRO \\\nimport Bad;", "__has_include i <y", "#undef __has_embed(<thing)",
        "#warning /*one\\\nline*/", "#pragma mark R\"(one\\\nline)\"", "#pragma other mark /*\n*/", "#define mark /*\n*/ 1",
        "#error message\n/*\n*/",
    ] {
        check(&format!("{opaque}\n{REAL}"), &[include(REAL)]);
    }
}

#[test]
fn a_header_name_can_look_like_a_comment() {
    for (text, form, mark) in [
        ("#include <a/*b.h>", "include", "#"), ("import <a/*b.h>;", "header-unit", "import"),
        ("#import <a/*b.h>", "import", "#"), ("#include_next <a/*b.h>", "include-next", "#"),
    ] {
        let secret = (SECRET, "include", "\"secret.h\"", 0, Some("secret.h"));
        check(&format!("{text}\n{SECRET}"), &[(mark, form, "<a/*b.h>", 0, Some("a/*b.h")), secret]);
    }
}

#[test]
fn every_directive_keeps_its_operand() {
    for (raw, value) in [
        ("H", "H"), ("A(B, C)", "A(B, C)"), (" A/**/B ", "A B"), ("A\\\nB", "AB"), ("A\t  /\\\n* x */   B", "A B"),
        ("P(\"x  y\",a##b)", "P(\"x  y\",a##b)"), ("A +  1 //c", "A + 1"), ("A/*\n*/(B)", "A (B)"),
        ("Λ(π)", "Λ(π)"), ("F(1'000)", "F(1'000)"), ("P(R\"x( /*  */ )x\")", "P(R\"x( /*  */ )x\")"),
    ] {
        check(&format!("#include {raw}"), &[("#", "include", value, COMPUTED, None)]);
    }
    for (word, operand, form, literal) in [
        ("include_next", "<foo/bar>", "include-next", Some("foo/bar")), ("import", "H(a)", "import", None),
        ("include_\\\nnext", "MACRO", "include-next", None), ("im\\\nport", "\"a b\"", "import", Some("a b")),
        ("embed", "\"d\" prefix(\"x\") suffix(3)", "embed", Some("d")), ("embed", "MAC(x)", "embed", None),
        ("include", r#""a\b.h""#, "include", Some(r"a\b.h")), ("include", "<h/* // x>", "include", Some("h/* // x")),
    ] {
        let flags = if literal.is_some() { 0 } else { COMPUTED };
        check(&format!("#{word} {operand}"), &[("#", form, operand, flags, literal)]);
    }
}

#[test]
fn a_broken_text_is_refused_at_its_line() {
    for (text, cause) in [
        ("#include", "invalid-operand"), ("#include /**/ ", "invalid-operand"), ("#include \"\"", "invalid-operand"),
        ("#include <>", "invalid-operand"),
        ("#include <broken", "cpp-unterminated-header"), ("#include \"x\n", "cpp-unterminated-header"),
        ("R\"bad delim(foo)\"", "cpp-raw-delimiter"), ("R\"abcdefghijklmnopq()\"", "cpp-raw-delimiter"),
        ("R\"tag(abc)\"", "cpp-unterminated-raw"), ("/*", "cpp-unterminated-comment"),
        ("import M", "cpp-incomplete-declaration"), ("import ;", "invalid-operand"),
    ] {
        let open_ended: &[&str] = if text.starts_with("#include <b") { &["<broken"] } else { &[] };
        assert_eq!(refused(text, cause, 1), open_ended, "{text:?}");
    }
    for (tail, cause) in [
        ("#define probe __has_include( <a/*b.h> )", "cpp-unterminated-comment"),
        ("#define X R\"(unterminated\n", "cpp-unterminated-raw"), ("#else /*", "cpp-unterminated-comment"),
        ("#warning use /*\n*/", "cpp-ambiguous-directive"), ("#pragma mark - R\"(\n)\"", "cpp-ambiguous-directive"),
        ("%:pragma /**/ mark /*\n*/", "cpp-ambiguous-directive"),
    ] {
        assert_eq!(refused(&format!("#include <stddef.h>\n{tail}"), cause, 2), ["<stddef.h>"]);
    }
}

#[test]
fn the_dialect_decides_what_a_raw_prefix_means() {
    let text = "x R\"(\"\n#include \"real.h\"\n//)\"";
    let count = |dialect| scan(text, dialect).0.len();
    assert_eq!((count(Dialect::Cpp), doubted(text, Dialect::Cpp)), (0, vec![]));
    assert_eq!((count(Dialect::C), doubted(text, Dialect::C)), (2, vec![1]));
    assert_eq!((count(Dialect::Hlsl), doubted(text, Dialect::Hlsl)), (1, vec![]));
}

#[test]
fn every_branch_counts() {
    for condition in [
        "#if 0", "#ifdef A", "#ifndef A", "#if 1\n#else", "#if A\n#elif B", "#if A\n#elifndef B", "%:if 0",
        "#if X\n#if Y\n#endif", "#if __has_include(<a/*b.h>)", "#if __has_embed(\"x/*\")",
        "#if __has_in\\\nclude /**/ ( <a/*b> )", "#if __has_include(<x>) && __has_embed(<y/*z>)",
        "#if 0\n#elif __has_include_next(<sys/stat.h>)",
    ] {
        let row = (REAL, "include", "\"real.h\"", CONDITIONAL, Some("real.h"));
        check(&format!("{condition}\n{REAL}\n#endif"), &[row]);
    }
}

#[test]
fn a_header_name_that_a_skipped_branch_reads_otherwise_is_refused() {
    for branch in [
        "#if 1\n#elif __has_include(<a/*b.h>)", "#if 0\n#if __has_include(<a/*b.h>)\n#endif", "#if 0\n#include <a/\\\n*b.h>",
        "#if 0\nimport <a/*b>;", "#if 0\n#include <a//b> \\\n", "#if 0\n#include <a'b.h> /*\n*/", "#if 0\n#include \"a\\\" /*\n*/",
    ] {
        let found = refused(&format!("{branch}\n#endif\n{REAL}"), "cpp-ambiguous-header", 2);
        assert_eq!(found, ["\"real.h\""], "no name is guessed: {branch}");
    }
    refused("#elif __has_include(</*>)", "cpp-ambiguous-header", 1);
    for name in [r"foo\bar.h", r"dir\\", "a/*b"] {
        let operand = format!("\"{name}\"");
        let row = ("#include", "include", &*operand, CONDITIONAL, Some(name));
        check(&format!("#ifdef _WIN32\n#include \"{name}\"\n#endif"), &[row]);
    }
}

#[test]
fn module_declarations_keep_name_and_flags() {
    for (text, mark, form, value, flags, literal) in [
        ("import \"a\";", "import", "header-unit", "\"a\"", 0, Some("a")),
        ("export import <b>;", "import", "header-unit", "<b>", EXPORTED, Some("b")),
        ("import\n<x//a>;", "import", "header-unit", "<x//a>", 0, Some("x//a")),
        ("import \"x\" [[attr]];", "import", "header-unit", "\"x\" [[attr]]", 0, Some("x")),
        ("import \"h\" [[v::a(\"x\", import, a < b)]];", "import", "header-unit",
         "\"h\" [[v::a(\"x\", import, a < b)]]", 0, Some("h")),
        ("export module M;", "module", "module-impl", "M", EXPORTED, None),
        ("module M:part;", "module", "module-impl", "M:part", 0, None),
        ("import :part;", "import", "module-import", ":part", 0, None),
        ("[[maybe_unused]] import M;", "import", "module-import", "M", 0, None),
        ("import M\n.\nN;", "import", "module-import", "M . N", 0, None),
        ("import GET(M);", "import", "module-import", "GET(M)", COMPUTED, None),
        ("import M [[deprecated]];", "import", "module-import", "M [[deprecated]]", 0, None),
        ("module; export module M;", "module M", "module-impl", "M", EXPORTED, None),
        ("im\\\nport M;", "im", "module-import", "M", 0, None),
        ("#if 0\nexport import M;\n#endif", "import", "module-import", "M", EXPORTED | CONDITIONAL, None),
        ("module \\u00\\\nE9.X;", "module", "module-impl", "\\u00E9.X", 0, None),
        ("export module M [[a([] <% return 1; %>)]];", "module", "module-impl", "M [[a([] <% return 1; %>)]]",
         EXPORTED, None),
    ] {
        check(text, &[(mark, form, value, flags, literal)]);
    }
    for second in ["\"i\"", "<i>", "import M", "module M"] {
        let (ops, errors) = scan(&format!("import \"h\" {second};"), Dialect::Cpp);
        assert_eq!((ops.len(), ops[0].literal.as_deref(), ops[0].flags), (1, None, COMPUTED));
        assert_eq!(errors, []);
    }
}

#[test]
fn a_macro_before_or_after_a_declaration_does_not_hide_it() {
    let prefixes = [
        "API_BEGIN\n", "_Pragma(\"GCC diagnostic push\")\n", "D(ui) ", "namespace N <\\\n% %\\\n> ", "extern \"C++\" <% ",
        "#if 0\nx\n#endif\n", "module;\n#if 0\nnamespace inactive {\n#endif\n", "#if 0\n(\n#endif\n", "#if 0\n[[\n#endif\n",
        "#ifdef OLD\nvoid f(int) {\n#else\nvoid f() {\n#endif\n}\n", "#define END }\nvoid f() { END\n",
        "#define CLOSE )\nvoid f(int a CLOSE {}\n", "#define END ]]\n[[maybe_unused END\nint x;\n",
        "#if A\n(\n#elif B\n#if C\n(\n#endif\n#else\n(\n#endif\n", "static\n#if A\nFLAG(a)\n#else\nint\n#endif\n",
        "template <typename T>\n#if A\nID(a)\n#endif\n", "static\n#if A\nint a;\n#else\nint b;\n#endif\n",
    ];
    for prefix in prefixes {
        for (text, form, value, flags, literal) in [
            ("import \"h\";", "header-unit", "\"h\"", 0, Some("h")), ("import\n<x//a>;", "header-unit", "<x//a>", 0, Some("x//a")),
            ("import M;", "module-import", "M", 0, None), ("import GET(M);", "module-import", "GET(M)", COMPUTED, None),
        ] {
            check(&format!("{prefix}{text}"), &[("import", form, value, flags, literal)]);
        }
        check(&format!("{prefix}export module M;"), &[("module M", "module-impl", "M", EXPORTED, None)]);
    }
    for (text, form, value, literal) in [
        ("import\n#pragma GCC poison zzz\n\"h\";", "header-unit", "\"h\"", Some("h")),
        ("import <h> A1 A2;", "header-unit", "<h> A1 A2", Some("h")),
        ("import \"h\" <:<:vendor::x:>:>;", "header-unit", "\"h\" <:<:vendor::x:>:>", Some("h")),
        ("import M.N:a.b X;", "module-import", "M.N:a.b X", None),
    ] {
        check(&format!("API_BEGIN\n{text}"), &[("import", form, value, 0, literal)]);
    }
    check("API export [[a]] import M;", &[module("M", EXPORTED)]);
    check("API module\n#if A\nM(\n#endif", &[]);
    for text in ["API import :M", "API module M[[", "\\N{} import", "1e+ import M"] {
        refused(text, "cpp-incomplete-declaration", 1);
    }
    refused("API module/*", "cpp-unterminated-comment", 1);
    check("API module M ATTR(1);", &[("module", "module-impl", "M ATTR(1)", 0, None)]);
    check("export module MOD(1);", &[("module", "module-impl", "MOD(1)", EXPORTED, None)]);
}

#[test]
fn import_and_module_can_be_names() {
    for text in [
        "module;", "module : /*trivia*/ private;", "obj.import(x);", "a->module(1);", "import(x);", "void import();",
        "int module;", "import = 1;", "namespace x { int import; }", "IMP M;", "module_name T;", "importé X;",
        "import\\u0061 X;", "import.member();", "module->f();", "void f() { module m = get(); }",
        "namespace N {\nmodule::Foo x;\n}", "void f() { import: return; }", "import::run();", "import : 3;",
        "module: return;", "import : {}", "void f(\nimport x\n);", "for (import x; ; ) {}", "for (; import; ) {}",
        "[[vendor::attr(import x)]]", "class\nmodule final {};", "struct\nimport : public Base {};",
        "c ?\nmodule : other;", "module x(int a\n#if 0\n; import;\n#endif\n) {}", "module x = get();", "module f();",
        "void f() {\n#if 0\n{\n#endif\nmodule m = get(); }", "void f() { module x (RP; }", "import x = 3;",
        "for (\n#if 0\n/*c*/\n#endif\nimport x; ; ) {}", "int\n#if A\nexport\n#else\n#endif\nmodule M;",
        "void f() { int x = 1; import: x; }", "template<int N> int import(int v); void f() { import<1>(2); }",
    ] {
        check(text, &[]);
    }
    for text in ["struct import {}; struct S { int a; import x; };", "class module; void f() {\nmodule x;\nmodule y, z = x; }"] {
        check(text, &[]);
    }
    // The type may be missing, and a value has no such name.
    check("struct S {\nimport x;\n};", &[("import x", "module-import", "x", 0, None)]);
    check("#if A\nstruct import;\n#endif\nvoid f() {\nimport x;\n}", &[("import x", "module-import", "x", 0, None)]);
    check("struct import;\nimport x;", &[("import x", "module-import", "x", 0, None)]);
    check("struct import;\nnamespace n {\nimport x.y;\n}", &[("import x", "module-import", "x.y", 0, None)]);
    check("struct import;\nnamespace n {\nimport \"h\";\n}", &[("import \"", "header-unit", "\"h\"", 0, Some("h"))]);
    for gap in ["/*c*/ ".repeat(33), format!("/*{}*/", "a".repeat(17000))] {
        check(&format!("void f(int import) {{ if (true) import {gap} = 1; }}"), &[]);
    }
    check(&format!("void f(int import, int x) {{ import <{}x; }}", " ".repeat(16400)), &[]);
}

#[test]
fn an_arm_starts_where_its_sibling_started() {
    for branch in SIBLINGS {
        check(&format!("#if A\n{{ (\n#{branch}\nimport M;\n#endif"), &[module("M", CONDITIONAL)]);
        check(&format!("int\n#if PICK\na;\n#{branch}\nimport;\n#endif"), &[]);
        let row = ("module", "module-impl", "M", CONDITIONAL, None);
        check(&format!("#if A\nexport\n#{branch}\nmodule M;\n#endif"), &[row]);
    }
    check("int\n#if A\na;\n#else\nb\n#endif\nimport GET(1);", &[module("GET(1)", COMPUTED)]);
    check("int\n#if A\n}\n#endif\nimport M;", &[module("M", 0)]);
    check("int\n#if A\nexport\n#else\nexport\n#endif\nimport M;", &[]);
    refused("int\n#if A\n}\n#endif\nmodule", "cpp-incomplete-declaration", 5);
    for open in ["{", "("] {
        refused(&format!("#if A\n{open}\n#endif\nmodule"), "cpp-incomplete-declaration", 4);
    }
    let row = ("module", "module-impl", "M", EXPORTED, None);
    check("export\n#if 0\nx\n#endif\nmodule M;", &[row]);
}

#[test]
fn a_declaration_that_the_arms_share_is_refused() {
    let refused = |text: &str, line| refused(text, "cpp-incomplete-declaration", line);
    for branch in SIBLINGS {
        assert_eq!(refused(&format!("export module\n#ifdef A\nM\n#{branch}\nN\n#endif\n;"), 1), [""; 0]);
        assert_eq!(refused(&format!("#if 0\nimport <cstddef>\n#{branch}\nimport \"s.h\";\n#endif"), 2), ["\"s.h\""]);
        // The include stays, and only the declaration goes.
        for end in [";", "#if INNER\n;\n#endif"] {
            let text = format!("{REAL}\nimport M\n#if PICK\n{end}\n#{branch}\n.N;\n#endif");
            assert_eq!(refused(&text, 2), ["\"real.h\""]);
        }
    }
    for (text, line) in [
        // Clang takes some of these, and GCC wants the whole declaration in one line.
        ("import M\n#if A\n;\n#endif", 1), ("import M\n#if A\n;\n#endif\n;", 1), ("import M\n#if A\n;\n#else\n;\n#endif", 1),
        ("import\n#if A\n\"h\"\n#endif\n;", 1), ("export module\n#if 0\n;\n#endif\nM;", 1),
        ("import\n#if A\n;\n#else\nM\n#endif\n;", 1), ("import\n#if A\nM\n#else\nN\n#endif\n;", 1),
        ("import M\n#if A\n.N\n#else\n.P\n#endif\n;", 1), ("module;\n#if A\nmodule M\n#else\nmodule N\n#endif\n;", 3),
        ("import M\n#if A\n;\n#endif\n.N;", 1),
        ("import M\n#if A\n;\n#endif\n:N;", 1), ("import M\n#if A\n#else\n;\n#endif", 1),
        ("#if A\nimport M\n#if B\n;\n#endif\n#else\n#endif\n.N;", 2),
        ("import M\n#if A\n;\n#endif\n#if B\nx;\n#else\n.N\n#endif", 1),
    ] {
        assert_eq!(refused(text, line), [""; 0], "{text:?}");
    }
    assert_eq!(refused("#if 0\nimport <cstddef>\n#endif\nimport \"s.h\";", 2), ["\"s.h\""]);
    for (head, arm, tail) in [
        ("import", "<cstddef>;", "\"s.h\";"), ("import", "\"safe.h\"", "\"s.h\";"), ("module", ":private;", "M;"),
        ("import M", ".N", ".P;"), ("import", "=", "\"s.h\";"), ("export module M", "(", ";"), ("import :", "return", "p;"),
    ] {
        assert_eq!(refused(&format!("{head}\n#if 0\n{arm}\n#endif\n{tail}"), 1), [""; 0]);
    }
}

#[test]
fn a_trigraph_leaves_the_text_undecided() {
    for (prefix, suffix) in [
        ("??=include <x>\n", ""), ("// ??/\n", "\n??="), ("\"??=\";\n", ""), ("", "\n/*???/??=*/"), ("// π??/\n", ""),
    ] {
        let text = format!("{prefix}{REAL}{suffix}");
        let at = ["??=", "??/"].iter().filter_map(|trigraph| text.find(trigraph)).min().unwrap();
        let operand = format!("trigraph:{}", sha256_hex(text.as_bytes()));
        let uncertain = (&text[at..], "include", &*operand, CppOp::TRIGRAPH_UNCERTAIN, None);
        let rows = [uncertain, include(REAL)];
        check(&text, &if prefix.is_empty() { [rows[1], rows[0]] } else { rows });
    }
}

#[test]
fn a_bracket_can_be_a_trigraph() {
    for before in ["namespace N ??< ??>\n", "??(??(maybe_unused??)??) ", "int a??(1??);\n", "API ", "extern \"C++\" ??< "] {
        check(&format!("{before}import M;"), &[module("M", 0)]);
    }
    check("API import M??(??(a??)??);", &[module("M[[a]]", 0)]);
    check("void f() ??< module m = get(); ??>", &[]);
    // Without trigraphs this is a quote, and the comment sign in it opens nothing.
    check("#if 0\nhuh??' /*\n#endif\n#include \"real.h\"\n/* */", &[include(REAL)]);
}

/// The names behind `#include`, whatever else the text has.
fn names(text: &str, dialect: Dialect) -> Vec<String> {
    scan(text, dialect).0.into_iter().filter(|op| op.form == "cpp-include").filter_map(|op| op.literal).collect()
}

#[test]
fn a_broken_line_hides_no_include_behind_it() {
    for (broken, opened) in [
        ("#include \"u.h", ""), ("#include <u.h", "u.h"), ("#include <u.h // <", "u.h"), ("#include <u.h /* c */", "u.h"),
        ("#include <", ""), ("#include", ""),
        ("#include \"\"", ""), ("#include <>", ""), ("#include 'u.h'", ""), ("#include \"u.h\" it's", "u.h"), ("#include \"u.h\" \"x", "u.h"),
        ("#include X \"a", ""), ("#if __has_include(<u.h\n#endif", ""), ("R\"bad x(y)\"", ""), ("R\"bad x\n\"", ""),
        ("R\"0123456789abcdefg(a)0123456789abcdefg\"", ""), ("import \"u.h", ""), ("import M it's;", ""), ("#error /*\n*/", ""),
        ("#warning R\"(\n)\"", ""), ("#endif", ""), ("#else\n#else", ""),
    ] {
        let expected: Vec<_> = ["a.h", opened, "x.h"].into_iter().filter(|name| !name.is_empty()).collect();
        let text = format!("#include \"a.h\"\n{broken}\n#include \"x.h\"\n/* */ int s;");
        assert_eq!(names(&text, Dialect::Cpp), expected, "{broken}");
        let skipped = format!("#include \"a.h\"\n#if 0\n{broken}\n#endif\n#include \"x.h\"\n/* */ int s;");
        assert_eq!(names(&skipped, Dialect::Cpp), expected, "{broken}");
    }
    // Clang ends this line in a branch that it reads. In a dead one, what is open takes the `#endif` for every compiler.
    for (open, cause) in [("R\"(", "cpp-unterminated-raw"), ("/*", "cpp-unterminated-comment")] {
        let mark = format!("#pragma mark {open}\n#include \"x.h\"\n#endif");
        assert_eq!(names(&format!("#if 1\n{mark}"), Dialect::Cpp), ["x.h"]);
        let fault = ScanError { cause, line: Some(2) };
        assert_eq!(scan(&format!("#if 0\n{mark}"), Dialect::Cpp), (vec![], vec![fault]));
    }
    for last in ["/* open", "R\"(open", "#define X R\"(open"] {
        let (ops, errors) = scan(&format!("#include \"a.h\"\n{last}\n#include \"x.h\""), Dialect::Cpp);
        assert_eq!((ops.len(), errors.len()), (1, 1), "{last}");
    }
    assert_eq!(names("#include <u.h\n#include \"x.h\"", Dialect::Hlsl), ["x.h"], "only GCC opens it");
    let doubtful = scan("#define R\n#error R\"(\n)\"", Dialect::Cpp).0;
    assert!(doubtful.iter().any(|op| op.operand.starts_with("raw-string:")), "{doubtful:?}");
    // The string that is no string here comes after the prefix of a next one.
    assert_eq!(names("#error R\"(\nR\"(x)\"\n#include \"x.h\"", Dialect::C), ["x.h"]);
    assert_eq!(names("#include \"a.h\" /* open\n#include \"x.h\"", Dialect::Cpp), ["a.h"]);
}

#[test]
fn a_name_that_ends_elsewhere_in_a_skipped_branch_hides_no_include() {
    // Clang opens `x.h` in each text. It skips the line, where `/*`, `//` and a quote mean what they mean anywhere.
    for skipped in [
        "#include \"a\\\" R\"(", "#include <a'b.h> R\"(", "#include <a//b> R\"(", "#include <a/*b.h>\nR\"( */",
        "#include <a/\\\n*b.h>\nR\"( */", "import <a/*b.h>;\nR\"( */", "%:embed <a/*b.h> limit(0)\nR\"( */",
    ] {
        let text = format!("#if 0\n{skipped}\n#endif\n#include \"x.h\"\n//)\"");
        assert_eq!(names(&text, Dialect::Cpp), ["x.h"], "{skipped}");
        let fault = ScanError { cause: "cpp-ambiguous-header", line: Some(2) };
        assert_eq!(scan(&text, Dialect::Cpp).1, [fault], "{skipped}");
    }
    // In a branch that is read, both compilers open `x.h`.
    let text = "#if A\n#include <a/*b.h>\n#include \"x.h\"\n/* */\n#endif\n#include \"y.h\"";
    assert_eq!(names(text, Dialect::Cpp), ["x.h", "y.h"]);
    // For Clang the name goes on behind `\"`, in every branch.
    let text = "#include \"a\\\" /*b\"\n#include \"x.h\"\n/* */";
    assert_eq!(names(text, Dialect::Cpp), ["x.h"]);
    assert_eq!(scan(text, Dialect::Cpp).1.len(), 1);
}

#[test]
fn a_warning_ends_where_each_compiler_ends_it() {
    let open = ["#warning /* gap", "#error /* gap", "#pragma mark /* gap", "%: /**/ war\\\nning it, /* gap"];
    let hidden = "#endif\n#include \"hidden.h\"\n#include 'it\n/* end */";
    for line in open {
        // Nobody reads these branches, so everybody sees comments.
        for (dead, end) in [
            ("#if 0", ""), ("#if 0 // off", ""), ("# if 0 /* off */", ""), ("#if 1\n#else", ""), ("#if 1\n#elif A", ""),
            ("#if A\n#elif 0", ""), ("#if 0\n#ifdef A", "#endif\n"),
        ] {
            for dialect in [Dialect::Cpp, Dialect::Hlsl] {
                let text = format!("{dead}\n{line}\n*/\n{line}\n{hidden}\n#endif\n{end}{REAL}");
                let (ops, errors) = scan(&text, dialect);
                assert_eq!((ops.len(), errors), (1, vec![]), "{dead} {line}");
            }
        }
        // Clang can read these. It opens the file before it complains about the `#endif` that is too many.
        for live in ["#if 1", "#ifdef A", "#if 0\n#else", "#if 0 + 1", "#if 0 /* */ + 1", "#if A\n#elif 1", "#if 0\n#elif A"] {
            let text = format!("#include \"a.h\"\n{live}\n{line}\n{hidden}\n#endif\n#include \"x.h\"\n/* */");
            assert_eq!(names(&text, Dialect::Cpp), ["a.h", "hidden.h", "x.h"], "{live} {line}");
        }
    }
    // Clang can read one of two branches and skip the other. If that matters, the first line is named.
    let two = |inside: &str| scan(&format!("#if A\n#warning /* a\n{inside}\n*/\n#endif\n#if B\n#error /* b\n*/\n#endif"), Dialect::Cpp).1;
    assert_eq!(two("only words"), []);
    assert_eq!(two("#include \"x.h\""), [ScanError { cause: "cpp-ambiguous-directive", line: Some(2) }]);
    // Behind a quote that nothing closes, nobody sees a comment. A comment in another line is one for all.
    for (line, found) in [("#warning it's /* gap", 1), ("#pragma x it's /* gap", 1), ("#pragma x /* gap", 0), ("#line 3 /* gap", 0)] {
        let text = format!("#if 1\n{line}\n#include \"x.h\"\n/* */\n#endif");
        assert_eq!(names(&text, Dialect::Cpp).len(), found, "{line}");
    }
    // Only GCC opens a name without its `>`, and for GCC the string goes on.
    assert_eq!(names("#pragma mark R\"(\n#include <x.h\n//)\"", Dialect::Cpp), [""; 0]);
    // Clang goes on behind the warning, and with the name behind `\"`.
    assert_eq!(names("#warning /*\n#include \"a\\\" /*gap\"\n#include \"x.h\"\n// */", Dialect::Cpp), ["x.h"]);
}

#[test]
fn a_line_that_a_compiler_can_skip_is_no_fault() {
    for broken in [
        "#include \"u.h", "#include <u.h", "#include", "#include \"\"", "#include X \"a", "#include \"u.h\" it's", "R\"bad x(y)\"",
        "#include <a//b.h>", "#include \"a\\\"", "#warning a /*\n*/", "#pragma mark R\"(\n)\"",
    ] {
        for condition in ["#if 0", "#ifdef A", "#if 1\n#else"] {
            assert_eq!(scan(&format!("{condition}\n{broken}\n#endif\n"), Dialect::Cpp).1, [], "{condition} {broken}");
        }
    }
    // Here a skipping compiler does not find the same lines.
    for (broken, cause) in [
        ("#include <a/*b.h>", "cpp-ambiguous-header"), ("#include <a//b.h> R\"(", "cpp-ambiguous-header"),
        ("R\"bad x\n#endif \"", "cpp-raw-delimiter"), ("#warning /*", "cpp-unterminated-comment"),
        ("export module M", "cpp-incomplete-declaration"),
    ] {
        let (_, errors) = scan(&format!("#if 0\n{broken}\n#endif\n"), Dialect::Cpp);
        assert_eq!(errors, [ScanError { cause, line: Some(2) }], "{broken}");
    }
}

#[test]
fn the_first_fault_is_named_and_a_limit_beside_it() {
    let causes = |text: &str| scan(text, Dialect::Cpp).1.into_iter().map(|error| error.cause).collect::<Vec<_>>();
    assert_eq!(causes("#include\n#include \"x\n/*"), ["invalid-operand"]);
    assert_eq!(causes(&format!("#include\n{}", "#if A\n".repeat(513))), ["invalid-operand", "cpp-conditional-cap"]);
    // Two declarations that go on in another arm, one of them behind an include.
    let shared = "#if A\n;\n#else\n.N;\n#endif\n";
    assert_eq!(refused(&format!("import M\n{shared}{REAL}\nimport M\n{shared}import O;"), "cpp-incomplete-declaration", 1), ["\"real.h\"", "O"]);
}

#[test]
fn a_header_name_with_a_trigraph_can_be_two_files() {
    let both = |text: &str, form, plain: Row<'_>, other: Row<'_>| {
        check(text, &[("#", form, plain.2, plain.3, plain.4), ("#", form, other.2, other.3, other.4)]);
    };
    let name = |operand, literal| ("", "", operand, 0, Some(literal));
    both("#include \"tri??>.h\"", "include", name("\"tri??>.h\"", "tri??>.h"), name("\"tri}.h\"", "tri}.h"));
    both("#include_next \"a???>\"", "include-next", name("\"a???>\"", "a???>"), name("\"a?}\"", "a?}"));
    let every = name("\"q??'??!??-??<??(??).h\"", "q??'??!??-??<??(??).h");
    both("#include \"q??'??!??-??<??(??).h\"", "include", every, name("\"q^|~{[].h\"", "q^|~{[].h"));
    // Without trigraphs the name ends at the first `>`.
    both("#include <tri??>.h>", "include", name("<tri??>.h>", "tri??"), name("<tri}.h>", "tri}.h"));
    both("#include <tri??>", "include", name("<tri??>", "tri??"), ("", "", "<tri}", COMPUTED, None));
    for before in ["", "API "] {
        let rows = [("<tri??>.h>", Some("tri??")), ("<tri}.h>", Some("tri}.h"))];
        let rows = rows.map(|(operand, literal)| ("import", "header-unit", operand, 0, literal));
        check(&format!("{before}import <tri??>.h>;"), &rows);
    }
    for (operand, literal) in [("\"a??.h\"", "a??.h"), ("\"d\" prefix(\"??>\")", "d")] {
        check(&format!("#embed {operand}"), &[("#", "embed", operand, 0, Some(literal))]);
    }
    assert_eq!(scan("#include \"tri??>.h\"", Dialect::C).0.len(), 2);
    assert_eq!(scan("#include \"tri??>.h\"", Dialect::Hlsl).0.len(), 1);
}

/// The lines of the strings that are raw for some compilers only. The includes around them stay.
fn doubted(text: &str, dialect: Dialect) -> Vec<u32> {
    let (ops, errors) = scan(text, dialect);
    assert_eq!(errors, [], "{text:?}");
    let doubt = format!("raw-string:{}", sha256_hex(text.as_bytes()));
    let (doubts, known): (Vec<_>, Vec<_>) = ops.iter().partition(|op| op.operand == doubt);
    assert!(known.iter().all(|op| op.operand == "\"real.h\""), "{text:?} {ops:?}");
    assert!(doubts.iter().all(|op| op.flags == CppOp::TRIGRAPH_UNCERTAIN && op.form == "cpp-include"));
    doubts.iter().map(|op| op.line).collect()
}

#[test]
fn a_string_that_only_some_compilers_read_as_raw_is_reported() {
    let hiding = "\"(\";\n#include \"a.h\"\nauto t=\")\";\n";
    for prefix in ["R", "LR", "uR", "UR", "u8R"] {
        let used = format!("{REAL}\nauto s={prefix}{hiding}{REAL}");
        assert_eq!(doubted(&used, Dialect::Cpp), [0; 0]);
        assert_eq!(doubted(&format!("#define {prefix}\n{used}"), Dialect::Cpp), [3]);
        for other in ["#define X ", "#undef ", "#pragma "] {
            assert_eq!(doubted(&format!("{other}{prefix}\n{used}"), Dialect::Cpp), [0; 0]);
        }
        for string in ["\"\"", "\"hi\"", "'c'", "\"hi\"\\\n", "R\"(x)\""] {
            let line = 1 + string.matches('\n').count() as u32;
            assert_eq!(doubted(&format!("{string}{prefix}{hiding}"), Dialect::Cpp), [line], "{string}{prefix}");
            assert_eq!(doubted(&format!("{string} {prefix}{hiding}"), Dialect::Cpp), [0; 0], "{string} {prefix}");
        }
    }
    let both = "#define R\nR\"(\n)\";\nR\"(\n)\"";
    assert_eq!(doubted(both, Dialect::Cpp), [2]);
}

#[test]
fn only_a_macro_that_can_replace_the_prefix_makes_doubt() {
    let used = format!("auto s=R\"(\";\n#include \"a.h\"\nauto t=\")\";\n{REAL}");
    for none in [
        "#define LR", "#define R(x) x", "#define R\\\n(x) x", "#define R\n#undef R", "#if A\n#define R\n#undef R\n#endif",
        "#if A\n#if B\n#define R\n#endif\n#undef R\n#endif",
    ] {
        assert_eq!(doubted(&format!("{none}\n{used}"), Dialect::Cpp), [0; 0], "{none}");
    }
    for some in [
        "#define R (x)", "#define R/**/(x)", "#undef R\n#define R", "#define R\n#undef LR",
        "#define R\n#if A\n#undef R\n#endif", "#if A\n#define R\n#else\n#undef R\n#endif", "#define R\n#if A\n#define R\n#undef R\n#endif",
        "#define R\n#pragma push_macro(\"R\")\n#undef R\n#pragma pop_macro(\"R\")",
        "#define R\n_Pragma(\"push_macro(\\\"R\\\")\")\n#undef R\n_Pragma(\"pop_\\\nmacro(\\\"R\\\")\")",
    ] {
        let line = 2 + some.matches('\n').count() as u32;
        assert_eq!(doubted(&format!("{some}\n{used}"), Dialect::Cpp), [line], "{some}");
    }
}

#[test]
fn a_string_with_one_end_in_both_readings_is_no_doubt() {
    for string in ["R\"(a)\"", "R\"x(a)x\"", "R\"(a\\\")\"", "R\"no raw\""] {
        assert_eq!(doubted(&format!("f({string});\n{REAL}"), Dialect::C), [0; 0], "{string}");
    }
    for string in ["R\"(\"/*)\"", "R\"(\n)\"", "R\"x()\")x\""] {
        assert_eq!(doubted(&format!("f({string});\n{REAL}\n/* */"), Dialect::C), [1], "{string}");
        assert_eq!(doubted(&format!("f({string});\n{REAL}\n/* */"), Dialect::Hlsl), [0; 0], "{string}");
    }
    assert_eq!(doubted("#define R\nR\"(a)\"", Dialect::Cpp), [0; 0]);
}

#[test]
fn a_raw_string_can_have_every_basic_character_in_its_delimiter() {
    for delimiter in ["$", "@", "`", "a$b@c`"] {
        check(&format!("R\"{delimiter}(\")\n#include <no>\n){delimiter}\";\n{REAL}"), &[include(REAL)]);
    }
}

#[test]
fn an_include_inside_a_declaration_comes_first() {
    check("/*é*/ import\n#include \"real.h\"\nM;", &[include(REAL), module("M", 0)]);
}

#[test]
fn hlsl_has_no_modules_but_balanced_conditions() {
    let hlsl = |text: &str| scan(text, Dialect::Hlsl);
    let (ops, errors) = hlsl("import M;\n#include_with_pragmas \"a\"\n#if X\n#else\n#include <b>\n#endif");
    let got: Vec<_> = ops.iter().map(|op| (op.form, &*op.operand, op.line, op.flags)).collect();
    assert_eq!(got, [("cpp-include", "\"a\"", 2, 0), ("cpp-include", "<b>", 5, CONDITIONAL)]);
    assert_eq!(errors, []);
    for (text, line) in [("#endif", 1), ("\n#else", 2), ("#if A\n#else\n#elif B\n#endif", 3), ("x\n#if A\n", 2)] {
        let error = ScanError { cause: "hlsl-unbalanced-conditional", line: Some(line) };
        assert_eq!(hlsl(text).1, [error]);
        assert_eq!(scan(text, Dialect::Cpp).1, []);
    }
}

#[test]
fn limits_hold() {
    let nested = |depth: usize| format!("{}{REAL}", "#if A\n".repeat(depth));
    assert_eq!(scan(&nested(512), Dialect::Cpp).0.len(), 1);
    assert_eq!(refused(&nested(600), "cpp-conditional-cap", 513), [""; 0]);
    // Two of the bytes are the quotes.
    let name = "é".repeat(4095);
    let operand = format!("\"{name}\"");
    check(&format!("#include {operand}"), &[("#", "include", &operand, 0, Some(&name))]);
    refused(&format!("#include \"{}x\"", "é".repeat(4095)), "layer-operand-cap", 1);
    let too_long = format!("#include {}\n{REAL}", "a ".repeat(4097));
    assert_eq!(refused(&too_long, "layer-operand-cap", 1), [""; 0]);
    let after = "é".repeat(20_000);
    refused(&format!("{after}\nAPI import /*{after}*/ \"s.h\";"), "cpp-incomplete-declaration", 2);
    refused(&format!("API import {}N;", "M.".repeat(33)), "cpp-incomplete-declaration", 1);
    assert_eq!(refused(&"#embed <a>\n".repeat(MAX_OPS + 1), "cpp-site-cap", 1_000_001).len(), MAX_OPS);
}

#[test]
fn the_window_holds_the_same_text_however_it_moves() {
    let text = "aé".repeat(3 * MAX_OPERAND);
    let mut window = Window::default();
    for at in [0, 1, 3, 6000, 6001, 60_000, 73_000] {
        let at = (at..).find(|&at| text.is_char_boundary(at)).unwrap();
        let expected: String = text[at..].chars().take(2 * MAX_OPERAND).collect();
        assert_eq!(window.move_to(&text, at), expected, "{at}");
    }
}

#[test]
fn a_reader_of_other_directives_can_use_the_cursor() {
    let mut cur = Cursor::new("#inc\\\nlude \"a.gd\" 'x\n", Dialect::Hlsl);
    let mut tokens = vec![];
    while let Some(ch) = cur.current().filter(|&ch| ch != '\n') {
        if ch == ' ' {
            cur.at += 1;
        } else {
            tokens.push(cur.token(false).unwrap());
        }
    }
    assert_eq!(tokens, ["#", "include", "\"a.gd\"", "'x"]);
    assert_eq!((cur.line, cur.unmatched), (2, true));
    assert_eq!(Cursor::new("<a", Dialect::Hlsl).token(true), invalid("cpp-unterminated-header", 1));
}
