"""Preprocessing matrix. Every positive checks the physical origin and normalized spelling."""
from hashlib import sha256

import pytest

from goodfence.config import CppLayerConfig, GoodfenceConfig
from goodfence.langs.registry import scan_files
from goodfence.langs._cpp_scan import scan_cpp_ops
from goodfence.layer_config import compact_json, is_external_name
from goodfence.model import (
    CPP_OP_COMPUTED as COMPUTED, CPP_OP_CONDITIONAL as CONDITIONAL,
    CPP_OP_EXPORTED as EXPORTED, CPP_OP_TRIGRAPH_UNCERTAIN as TRI, CppLayerOp, LayerKey, LayerRule,
)


def check(text, *expected):
    """Expected rows identify the physical introducer independently of tokenization."""
    ops, errors = scan_cpp_ops(text)
    assert not errors
    normalized = text.removeprefix("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    want = []
    for start, form, operand, flags, literal in expected:
        pos = normalized.index(start) if isinstance(start, str) else start
        delimiter = "none" if literal is None else "angle" if operand.startswith("<") else "quote"
        want.append(CppLayerOp("cpp-" + form, 1 + normalized.count("\n", 0, pos), pos,
                               delimiter, operand, literal, flags))
    assert ops == tuple(want)

    # Give each literal internal ownership but no provider, so every positive
    # exercises the durable unresolved key and physical aggregation as well.
    names = {op.literal_or_none for op in want if op.literal_or_none and is_external_name("cpp", op.literal_or_none)}
    rule = LayerRule("matrix", ("cpp",), ("**",), ("private/**",), (), (), True, "Dependency must resolve.")
    cfg = GoodfenceConfig(cpp=CppLayerConfig((), tuple(sorted(names))), layer_rules=(rule,))
    measurement = scan_files({"case.inc": text}, config=cfg).layers
    assert measurement.status == "complete"
    sites = {}
    for op in want:
        key = LayerKey("matrix", "cpp", "case.inc", "unresolved", compact_json([op.form, op.operand]))
        sites.setdefault(key, []).append((op.line, op.offset))
    assert {k: [(s.line, s.offset) for s in v.sites] for k, v in measurement.edge_records.items()} == sites


def inc(mark=0, name="real.h", flags=0):
    return mark, "include", f'"{name}"', flags, name


REAL = '#include "real.h"'
SECRET = '#include "secret.h"'


@pytest.mark.parametrize("text,mark", [
    ('%:include "real.h"', "%:"), ('#inc\\\nlude "real.h"', "#"),
    ('#include "re\\\nal.h"', "#"), ('# /*x*/ include /*y*/ "real.h"', "#"),
    ('#include"real.h"', "#"), ("\f" + REAL, "#"), ("/*x*\\\n/ " + REAL, "#"),
])
def test_fable_clang21(text, mark):
    check(text, inc(mark))


@pytest.mark.parametrize("text,form,mark", [
    ("#include <a/*b.h>", "include", "#"),
    ("import <a/*b.h>;", "header-unit", "import"),
    ("#import <a/*b.h>", "import", "#"),
    ("#include_next <a/*b.h>", "include-next", "#"),
])
def test_carbon_header_before_comment(text, form, mark):
    check(text + "\n" + SECRET, (mark, form, "<a/*b.h>", 0, "a/*b.h"), inc(SECRET, "secret.h"))


@pytest.mark.parametrize("prefix", [
    "/* start *\\\n/ ", 'R\\\n"d(" /*\n)d";\n',
    "int x;/*\n*/" + REAL + "\n", "// comment \\ \t\v\f\n" + REAL + "\n",
])
def test_carbon_opaque_boundaries(prefix):
    check(prefix + SECRET, inc(SECRET, "secret.h"))


@pytest.mark.parametrize("text,mark", [
    ('%:include"real.h"', "%:"), ('%\\\n:include "real.h"', "%"),
    ("\v%: /*a*/include \"real.h\"", "%:"), ('%:inc\\\nlude "real.h"', "%:"),
    ("##include <x>\n" + REAL, REAL), ("%:%:include <x>\n" + REAL, REAL),
    ("%:\\\n%:include <x>\n" + REAL, REAL), ("#\\\n#include <x>\n" + REAL, REAL),
    ("x%:include <x>\n" + REAL, REAL),
])
def test_digraph_munch(text, mark):
    check(text, inc(mark))


@pytest.mark.parametrize("prefix,suffix", [
    ("??=include <x>\n", ""), ("// ??/\n", "\n??="),
    ('"??=";\r\n', ""), ("", "\n/*??/??=*/"), ("\ufeff// π??/\r", ""),
])
def test_trigraph_first_only(prefix, suffix):
    text = prefix + REAL + suffix
    norm = text.removeprefix("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    tri = ("??", "include", "trigraph:" + sha256(norm.encode()).hexdigest(), TRI, None)
    check(text, *((tri, inc(REAL)) if prefix else (inc(REAL), tri)))


@pytest.mark.parametrize("prefix,body", [
    ("\ufeff", REAL), ("// π\n", REAL), ("// π\r\n", REAL), ("// π\r", REAL),
    ("\r\n\r", '#include \\\r\n"real.h"'), ("\n", '# inc\\\rlude "real.h"'),
    ("", '#\\\ninclude "real.h"'), ("", '#incl\\ \nude "real.h"'),
    ("", '#i\\\t\nnclude "real.h"'), ("", '#in\\\v\nclude "real.h"'),
    ("", '#inclu\\\f\nde "real.h"'), ("", '#i\\\nncl\\\nude "real.h"'),
    ("", '#include "real.\\ \r\nh"'), ("\\\n", REAL),
    ("/\\\n*comment*/", REAL), ("//gone\\\ncontinued\n", REAL),
    ('#line 10000 "fake"\r\n', REAL), ("/*a\r\nb\rc*/", REAL),
])
def test_physical_coordinates(prefix, body):
    check(prefix + body, inc(body.split("\\")[0]))


@pytest.mark.parametrize("opaque", [
    '// #include "fake"', '/*\n#include <fake>\n*/', '/\\\n/ #include <fake>',
    '/* #include <bad> *\\ \n/', 'const char* a = "#include <bad>";',
    '"\\" //"\n', r"char x = '\'';", "int n = 1'234'567;", "auto n=0x1'abcP+12;",
    "auto n=.1'2e-3;", "0x1p+5R\"not_a_raw\"", '"unclosed', "'unclosed",
    'u8"escaped \\" quote"', 'L\'"\'', "U'\\n'", 'u"\\\n#include <fake>"',
    'R"(\n#include <fake>\n)"', 'u8R"tag()other"\n#include <fake>\n)tag"',
    'uR"abcdefghijklmnop(\n#include <fake>\n)abcdefghijklmnop"',
    'UR"d()d\\\n"\n#include <fake>\n)d"', 'LR"x(" /* )x"',
    'u\\\n8R"*( //\n#include <bad>\n)*"', 'R"foo(")foo"',
    'éR"ordinary"', r'\u0041R"ordinary"', 'nameR"ordinary"',
    'x /* \n */ #include <bad>', 'x\\\n#include <bad>',
    '#define H(x) \\\n #include <fake>', '#define T R"(\n#include <bad>\n)"',
    '#includeé <bad>', '#include\\u00AA <bad>', '#include_more "fake"',
    '#include\\U00000061 <bad>', '#include\\u{61} <bad>', '#includex <bad>',
])
def test_opaque_and_identifier_controls(opaque):
    check(opaque + "\n" + REAL, inc(REAL))


@pytest.mark.parametrize("raw,value", [
    ("H", "H"), ("A(B, C)", "A(B, C)"), (" A/**/B ", "A B"),
    ("A\\\nB", "AB"), ("A\t  /\\\n* x */   B", "A B"),
    ('P("x  y",a##b)', 'P("x  y",a##b)'), ("A +  1 //c", "A + 1"),
    ("A/*\n*/(B)", "A (B)"), ("Λ(π)", "Λ(π)"), ("F(1'000)", "F(1'000)"),
    ('P(R"x( /*  */ )x")', 'P(R"x( /*  */ )x")'),
])
def test_computed_identity(raw, value):
    check("#include " + raw, (0, "include", value, COMPUTED, None))


@pytest.mark.parametrize("raw,cause", [
    ("#include", "invalid-operand"), ("#include /**/ ", "invalid-operand"),
    ('#include ""', "invalid-operand"), ("#include <>", "invalid-operand"),
    ("#include <broken", "cpp-unterminated-header"), ('#include "x\n', "cpp-unterminated-header"),
    ('R"bad delim(foo)"', "cpp-raw-delimiter"), ('R"abcdefghijklmnopq()"', "cpp-raw-delimiter"),
    ('R"tag(abc)"', "cpp-unterminated-raw"), ("/*", "cpp-unterminated-comment"),
    ("import M", "cpp-incomplete-declaration"), ("import ;", "invalid-operand"),
])
def test_malformed(raw, cause):
    ops, errors = scan_cpp_ops(raw)
    assert not ops and [(e.cause, e.line_or_none) for e in errors] == [(cause, 1)]


@pytest.mark.parametrize("condition", [
    "#if 0", "#ifdef A", "#ifndef A", "#if 1\n#else", "#if A\n#elif B",
    "#if A\n#elifdef B", "#if A\n#elifndef B", "#if X\n#if Y\n#endif", "%:if 0",
    "#if __has_include(<a/*b.h>)", "#if __has_include_next(<a//b.h>)",
    '#if __has_embed("x/*")', "#if __has_in\\\nclude /**/ ( <a/*b> )",
    "#if __has_include(HEADER(x))", "#if __has_include(<x>) && __has_embed(<y/*z>)",
    "#if 0\n#define A 1", "#if 1\n#if 0\n#else",
])
def test_branches_and_probes(condition):
    check(condition + "\n" + REAL + "\n#endif", inc(REAL, flags=CONDITIONAL))


@pytest.mark.parametrize("text", [
    "__has_include(<a/*b>)", '__has_include_next("file")', '#if __has_embed(<a//b>)\n#endif',
    '#define probe __has_include( <a/*b.h> ) */', '#define MACRO \\\nimport Bad;',
])
def test_no_probe_edges(text):
    check(text)


@pytest.mark.parametrize("keyword,op,form,lit", [
    ("include_next", '"a.h"', "include-next", "a.h"),
    ("include_next", "<foo/bar>", "include-next", "foo/bar"),
    ("include_next", "MACRO", "include-next", None),
    ("include_\\\nnext", "<x>", "include-next", "x"),
    ("import", "<a//b>", "import", "a//b"), ("import", '"a b"', "import", "a b"),
    ("import", "H(a)", "import", None), ("im\\\nport", '"x"', "import", "x"),
    ("embed", "<binary>", "embed", "binary"), ("embed", '"data" limit(4)', "embed", "data"),
    ("embed", '"d" prefix(1, 2) suffix(3)', "embed", "d"), ("embed", "MAC(x)", "embed", None),
    ("include", r'"a\b.h"', "include", r"a\b.h"), ("include", "<h/* // x>", "include", "h/* // x"),
])
def test_other_directives(keyword, op, form, lit):
    check("#" + keyword + " " + op, (0, form, op, 0 if lit else COMPUTED, lit))


@pytest.mark.parametrize("text,keyword,form,value,flags,lit", [
    ('import "a";', "import", "header-unit", '"a"', 0, "a"),
    ('export import <b>;', "import", "header-unit", "<b>", EXPORTED, "b"),
    ('import\n<x//a>;', "import", "header-unit", "<x//a>", 0, "x//a"),
    ('export\nimport "a/*b";', "import", "header-unit", '"a/*b"', EXPORTED, "a/*b"),
    ('import "x" [[attr]];', "import", "header-unit", '"x" [[attr]]', 0, "x"),
    ("module A;", "module", "module-impl", "A", 0, None),
    ("export module M;", "module", "module-impl", "M", EXPORTED, None),
    ("module M:part;", "module", "module-impl", "M:part", 0, None),
    ("import :part;", "import", "module-import", ":part", 0, None),
    ("import M.N;", "import", "module-import", "M.N", 0, None),
    ("export import M;", "import", "module-import", "M", EXPORTED, None),
    ("[[maybe_unused]] import M;", "import", "module-import", "M", 0, None),
    ("import M\n.\nN;", "import", "module-import", "M . N", 0, None),
    ("import GET(M);", "import", "module-import", "GET(M)", COMPUTED, None),
    ("module; export module M;", "module M", "module-impl", "M", EXPORTED, None),
    ("int x; import /**/ A;", "import", "module-import", "A", 0, None),
    ("#if 0\nexport import M;\n#endif", "import", "module-import", "M", EXPORTED | CONDITIONAL, None),
    ("im\\\nport M;", "im", "module-import", "M", 0, None),
])
def test_module_declarations(text, keyword, form, value, flags, lit):
    check(text, (keyword, form, value, flags, lit))


@pytest.mark.parametrize("text", [
    "module;", "module :private;", "module : /*trivia*/ private;", "obj.import(x);",
    "a->module(1);", "import(x);", "void import();", "int module;", "import = 1;",
    "namespace x { int import; }", "IMP M;", "module_name T;", "importé X;", "import\\u0061 X;",
])
def test_ordinary_identifiers(text):
    check(text)


@pytest.mark.parametrize("text", ["import.member();", "module.name = 1;", "module->f();"])
def test_member_at_statement_start(text):
    check(text)


def test_module_attribute_does_not_make_the_name_computed():
    check("import M [[deprecated]];", (0, "module-import", "M [[deprecated]]", 0, None))


def test_unterminated_computed_argument():
    ops, errors = scan_cpp_ops('#include MACRO("oops)\n')
    assert not ops and errors[0].cause == "invalid-operand"


@pytest.mark.parametrize("escape", ["\\u00\\\nAA", "\\U\\ \n000000B7", "\\u{0\\\n061}", "\\N{LATIN\\\n LETTER A}"])
def test_spliced_identifier_escapes(escape):
    check("#include" + escape + " <bad>\n" + REAL, inc(REAL))


UNICODE_SPACE = "\u0085\u00a0\u1680\u180e" + "".join(map(chr, range(0x2000, 0x200b))) + "\u2028\u2029\u202f\u205f\u3000"


@pytest.mark.parametrize("space", UNICODE_SPACE + "\ufeff")
def test_r2_horizontal_unicode(space):
    check(" " + space + REAL, inc("#"))
    check(space + "%:include" + space + '"real.h"', inc("%:"))
    check("x" + space + REAL)  # Even U+2028 and U+2029 preserve logical line state.


@pytest.mark.parametrize("prefix", [
    '_Pragma("GCC diagnostic push")\n', "API_BEGIN\n", "DECLARE_LOG(ui)\n",
    "namespace N <% %> ", "namespace N <\\\n% %\\\n> ",
])
def test_r2_module_boundaries(prefix):
    check(prefix + 'import "real.h";', ("import", "header-unit", '"real.h"', 0, "real.h"))
    check(prefix + "import M;", ("import", "module-import", "M", 0, None))
    check(prefix + "export module M;", ("module", "module-impl", "M", EXPORTED, None))


@pytest.mark.parametrize("ordinary", [
    "void f() { module m = get(); }", "namespace N {\nmodule::Foo x;\n}",
    "void f() { import: return; }", "void f() { module: return; }",
    "namespace N <% void f() <%\nmodule m = get();\n%> %>",
    "module::run();", "import::run();", "module : /**/ :run();", "import : 3;",
    "import: return;", "module: return;", "import : {}",
])
def test_r2_module_identifiers(ordinary):
    check(ordinary + "\nimport :part;", ("import :part", "module-import", ":part", 0, None))


@pytest.mark.parametrize("directive", ["define X", "undef", "pragma", "error", "warning", "line"])
@pytest.mark.parametrize("probe", ["__has_include", "__has_include_next", "__has_embed"])
def test_r2_directive_probe(directive, probe):
    check(f"#{directive} {probe}(<thing)\n" + REAL, inc(REAL))


@pytest.mark.parametrize("body", ["{ return 1; }", "<% return 1; %>"])
def test_r2_nested_attribute(body):
    value = f"M [[vendor::attr([] {body})]]"
    check(f"export module {value}; import M;", ("module", "module-impl", value, EXPORTED, None),
          ("import", "module-import", "M", 0, None))


@pytest.mark.parametrize("probe", ["__has_include", "__has_include_next", "__has_embed"])
def test_r3_conditional_probe(probe):
    for condition in (f"#if {probe}(<a/*b>)", f"#if 0\n#elif {probe}(<sys/stat.h>)"):
        check(f"{condition}\n{REAL}\n#endif", inc(REAL, flags=CONDITIONAL))
    ops, errors = scan_cpp_ops(f"#if 0\n#elif {probe}(<a/*b>)\n{REAL}\n#endif")
    assert not ops and [(e.cause, e.line_or_none) for e in errors] == [("cpp-ambiguous-header", 2)]


@pytest.mark.parametrize("text", [
    '\u180e#include "real.h"', '#\u180einclude "real.h"', '#include\u180e"real.h"',
    'int x;\n\u180e%:include "real.h"',
])
def test_r3_mongolian_vowel_separator(text):
    check(text, inc("%:" if "%:" in text else "#"))


@pytest.mark.parametrize("tail,cause", [
    ("#define probe __has_include( <a/*b.h> )", "cpp-unterminated-comment"),
    ("#define X /*", "cpp-unterminated-comment"),
    ("#define X /*\n", "cpp-unterminated-comment"),
    ('#define X R"(unterminated\n', "cpp-unterminated-raw"),
    ('#pragma X R"0123456789abcdefg(a)0123456789abcdefg"\n', "cpp-raw-delimiter"),
    ("#else /*", "cpp-unterminated-comment"),
])
def test_r3_last_directive(tail, cause):
    ops, errors = scan_cpp_ops("#include <stddef.h>\n" + tail)
    assert [op.operand for op in ops] == ["<stddef.h>"]
    assert [(e.cause, e.line_or_none) for e in errors] == [(cause, 2)]


@pytest.mark.parametrize("prefix", [
    "module;\n#if 0\nnamespace inactive {\n#endif\n",
    "#if 0\n{\n#endif\n", "#if 0\n<%\n#endif\n", "#if 0\n(\n#endif\n",
    "#ifdef OLD_API\nvoid f(int) {\n#else\nvoid f() {\n#endif\n}\n",
    "#ifndef A\n(\n#elif B\n(\n#elifdef C\n(\n#elifndef D\n(\n#else\n(\n#endif\n); ",
    "#if A\n(\n#elif B\n#if C\n(\n#endif\n#else\n(\n#endif\n",
    "#define END }\nvoid f() { END\n", "#define NS_END }\nnamespace a { NS_END ",
    '_Pragma("GCC diagnostic push") ', "#define API_BEGIN\nAPI_BEGIN ",
    "#define D(n) int log_##n;\nD(ui) ", 'extern "C++" <% ',
])
def test_r3_dependency_contexts(prefix):
    check(prefix + 'im\\\nport /*c*/ "h" /*c*/ ;', ("im\\", "header-unit", '"h"', 0, "h"))
    check(prefix + "import\n<x//a>;", ("import", "header-unit", "<x//a>", 0, "x//a"))
    check(prefix + "import H;", ("import", "module-import", "H", 0, None))
    check(prefix + "export module M;", ("module M", "module-impl", "M", EXPORTED, None))


@pytest.mark.parametrize("prefix", [
    "#define CLOSE_P )\nvoid f(int a CLOSE_P {}\n",
    "#if 0\n[\n#endif\n",
    "#if 0\n[[\n#endif\n",
    "#define END_ATTR ]]\n[[maybe_unused END_ATTR\nint x;\n",
    "#ifdef A\n[[maybe_unused\n#else\n[[maybe_unused\n#endif\n]] int x;\n",
])
def test_module_after_unbalanced_delimiters(prefix):
    check(prefix + 'import "storage/secret.h";',
          ("import", "header-unit", '"storage/secret.h"', 0, "storage/secret.h"))
    check(prefix + "import M;", ("import", "module-import", "M", 0, None))
    check(prefix + "export module M;", ("module", "module-impl", "M", EXPORTED, None))


def test_module_function_parameter_depth():
    check("module x(int a) {}")
    # An inactive semicolon inside the parameter list cannot start a declaration.
    check("module x(int a\n#if 0\n; import;\n#endif\n) {}")


@pytest.mark.parametrize("prefix", [
    "#if 0\n[\n#endif\n",
    "#ifdef A\n[[maybe_unused\n#else\n[[maybe_unused\n#endif\n]] int x;\n",
])
def test_branch_restores_attribute_depth(prefix):
    check(prefix + "import GET(M);", ("import", "module-import", "GET(M)", COMPUTED, None))


@pytest.mark.parametrize("ordinary", [
    "void f(\nimport x\n);", "void f(int a,\nimport x\n);",
    "for (import x; ; ) {}", "for (; import; ) {}",
    "[[vendor::attr(import x)]]", "[[import]]", "void f() { module m = get(); }",
    "namespace N { module::Foo x; }", "class\nmodule final {};",
    "struct\nimport : public Base {};", "c ?\nmodule : other;",
])
def test_module_identifier_controls(ordinary):
    check(ordinary)


@pytest.mark.parametrize("branch", ["else", "elif X", "elifdef X", "elifndef X"])
def test_r3_sibling_restores_scope(branch):
    text = f"#if A\n{{ (\n#{branch}\nimport M;\n#endif"
    check(text, ("import", "module-import", "M", CONDITIONAL, None))


@pytest.mark.parametrize("decl,form,operand,flags,lit", [
    ('import "x" [[attr]];', "header-unit", '"x" [[attr]]', 0, "x"),
    ("export import : /*x*/ part;", "module-import", ": part", EXPORTED, None),
    ("import M /**/ . N:p;", "module-import", "M . N:p", 0, None),
    ("export module M:part [[attr]];", "module-impl", "M:part [[attr]]", EXPORTED, None),
    ("module \\u00\\\nE9.X;", "module-impl", "\\u00E9.X", 0, None),
    ("import\u180eM.\\\nN/**/;", "module-import", "M.N", 0, None),
])
def test_r3_contextual_lookahead(decl, form, operand, flags, lit):
    check("API_BEGIN " + decl, ("module" if form == "module-impl" else "import", form, operand, flags, lit))


@pytest.mark.parametrize("ordinary", [
    "int\nimport;", "using import = int;\nvoid f(\nimport x\n) {}",
    "using import = int;\nvoid f(\nimport x\n);", "class\nmodule final { int x; };",
    "struct Base {};\nstruct\nimport : public Base { int x; };",
    "void f(\n#if X\n)\n#else\nimport x;\n#endif\n);",
    "int f(\nmodule m);", "auto v = c ?\nmodule : other;",
    "void f() {\n#if 0\n{\n#endif\nmodule m = get(); }",
    "void f() { obj.\nimport x; }", "int\nmodule m;", "A::\nimport x;",
    "void f() { import: return; }", "void f() { module x (RP; }",
    "module x = get();", "module f();", "import x = 3;",
])
def test_r3_continued_identifiers(ordinary):
    check(ordinary)


@pytest.mark.parametrize("statement", [
    "module x = [] { return 1; }();", "module x(\n#define LP )\nLP;", "#define RP )\nmodule x (RP;",
])
def test_r3_macro_declaration_does_not_consume_import(statement):
    check('#define module int\n' + statement + '\nimport "h";', ("import", "header-unit", '"h"', 0, "h"))


@pytest.mark.parametrize("branch", [
    "#if 1\n#elif __has_include(<a/*b.h>)", "#if 0\n#if __has_include(<a/*b.h>)",
    "#if 0\n#include <a/*b.h>", "#if 0\n#include <a/\\\n*b.h>",
    '#if 0\n#include <a//b> R"(', '#if 1\n#elif __has_include(<a"b>) R"(',
    "#if 0\n#include <a'b.h> R\"(", '#if 0\n#include "a\\" R"(',
    '#if 1\n#elif __has_include("a\\") R"(', "#if 0\nimport <a/*b.h>;",
])
def test_r3_ambiguous_header(branch):
    tail = '\nR"( */' if "/*" in branch.replace("\\\n", "") else ""
    tail += "\n#endif" * branch.count("#if") + "\n" + SECRET + '\n//)"'
    ops, errors = scan_cpp_ops(branch + tail)
    assert not ops and [(e.cause, e.line_or_none) for e in errors] == [("cpp-ambiguous-header", 2)]


@pytest.mark.parametrize("name", [r"foo\bar.h", "dir\\\\", "a/*b"])
def test_r3_conditional_literal(name):
    check(f'#ifdef _WIN32\n#include "{name}"\n#endif', inc("#include", name, CONDITIONAL))


@pytest.mark.parametrize("directive", ["#warning use storage", "#error", "#pragma mark - storage",
                                        "%:pragma /**/ ma\\\nrk"])
@pytest.mark.parametrize("opening,closing", [("/*", "/* view */"), (' R"(', '//)"')])
def test_raw_directive_cannot_hide_include(directive, opening, closing):
    ops, errors = scan_cpp_ops(f"{REAL}\n{directive}{opening}\n{SECRET}\n{closing}")
    assert [op.literal_or_none for op in ops] == ["real.h"]
    assert [(e.cause, e.line_or_none) for e in errors] == [("cpp-ambiguous-directive", 2 + directive.count("\n"))]


@pytest.mark.parametrize("directive", [
    "#warning /*one\\\nline*/", '#pragma mark R"(one\\\nline)"',
    "#pragma other mark /*\n*/", "#pragma\nmark /*\n*/", "#error message\n/*\n*/",
])
def test_raw_directive_scope(directive):
    check(directive + "\n" + REAL, inc(REAL))


@pytest.mark.parametrize("prefix", [
    "DECLARE_LOG(ui)", '_Pragma("GCC diagnostic push")', "API_BEGIN",
    "#define NS_END }\nnamespace n { NS_END", "#define CLOSE_P )\nvoid f(int x CLOSE_P {}",
    "#define END_ATTR ]]\n[[maybe_unused END_ATTR int x;",
    "#if 0\nx\n#endif", "#if 0\n(\n#endif", "#if 0\n{\n#endif",
])
def test_computed_import_after_macro_or_conditional(prefix):
    for value in ("HDR(secret)", "MOD(1)", "NAME()"):
        check(f"{prefix}\nimport {value};", ("import", "module-import", value, COMPUTED, None))


@pytest.mark.parametrize("prefix", ["API_BEGIN\n", "#if 0\nx\n#endif\n"])
@pytest.mark.parametrize("decl,form,value,flags,lit", [
    ('import\n#pragma GCC poison zzz\n"h";', "header-unit", '"h"', 0, "h"),
    ('import\n#if 1\n"h"\n#endif\n;', "header-unit", '"h"', 0, "h"),
    ('import "h"\n#if 1\n;\n#endif', "header-unit", '"h"', 0, "h"),
    ('import "h" NOWARN;', "header-unit", '"h" NOWARN', 0, "h"),
    ('import "h" <:<:vendor::x:>:>;', "header-unit", '"h" <:<:vendor::x:>:>', 0, "h"),
    ('import <h> SUF;', "header-unit", "<h> SUF", 0, "h"),
    ("import M\n#if 1\n;\n#endif", "module-import", "M", 0, None),
    ("export module M\n#if 1\n;\n#endif", "module-impl", "M", EXPORTED, None),
    ("import\n%:if 1\nM\n%:endif\n;", "module-import", "M", 0, None),
    ("import M SUF;", "module-import", "M SUF", 0, None),
    ("import M <:<:attr:>:>;", "module-import", "M <:<:attr:>:>", 0, None),
    ("export module M:a.b;", "module-impl", "M:a.b", EXPORTED, None),
    ("import :a.b;", "module-import", ":a.b", 0, None),
    ("import M.N:a.b X;", "module-import", "M.N:a.b X", 0, None),
    ("module M API_ATTR(1);", "module-impl", "M API_ATTR(1)", 0, None),
])
def test_contextual_declaration_forms(prefix, decl, form, value, flags, lit):
    keyword = "module" if form == "module-impl" else "import"
    check(prefix + decl, (keyword, form, value, flags, lit))


def test_partition_after_inactive_brace():
    check("module;\n#if 0\n{\n#endif\nexport module M:a.b;",
          ("module M", "module-impl", "M:a.b", EXPORTED, None))
    check("export module M;\n#if 0\nx\n#endif\nimport :a.b;",
          ("module", "module-impl", "M", EXPORTED, None), ("import", "module-import", ":a.b", 0, None))


@pytest.mark.parametrize("text", [
    "module;\nmodule storage.secret API_ATTR(1);", "module M API_ATTR(1);",
    "import storage.secret END\nint g = 0;", 'import "storage/secret.h" SEMI\nint g = 0;',
    'API_BEGIN\nimport "storage/secret.h" SEMI', "API_BEGIN\nimport M SEMI",
    "API_BEGIN\nimport M SEMI\nint g = 0;", "API_BEGIN\nimport M SEMI\n",
    "API_BEGIN\nimport " + "/*c*/ " * 33 + "HDR(1);",
])
def test_macro_suffix_preserves_dependency(text):
    ops, errors = scan_cpp_ops(text)
    if text.rstrip().endswith("SEMI"):
        assert not ops and [e.cause for e in errors] == ["cpp-incomplete-declaration"]
    else:
        assert len(ops) == 1 and not errors
        assert ops[0].form == ("cpp-module-impl" if text.startswith("module") else
                               "cpp-header-unit" if '"' in text else "cpp-module-import")


@pytest.mark.parametrize("head,noise,tail", [
    ("import", "=", '"storage/secret.h";'), ("import", ".", '"storage/secret.h";'),
    ("import", "=", "M;"), ("export module", "=", "M;"), ("export module M", "(", ";"),
    ("import :", "return", "part;"),
])
def test_conditional_cannot_cancel_declaration(head, noise, tail):
    ops, errors = scan_cpp_ops(f"{head}\n#if 0\n{noise}\n#endif\n{tail}")
    assert not ops and [(e.cause, e.line_or_none) for e in errors] == [("cpp-incomplete-declaration", 1)]


def test_conditional_empty_semicolon():
    check("export module\n#if 0\n;\n#endif\nM;", ("module", "module-impl", "M", EXPORTED, None))


@pytest.mark.parametrize("branch", ["else", "elif X", "elifdef X", "elifndef X"])
def test_conditional_declaration_context(branch):
    check(f"int\n#if PICK\na;\n#{branch}\nimport;\n#endif")


@pytest.mark.parametrize("branch", ["else", "elif X", "elifdef X", "elifndef X"])
def test_conditional_export_context(branch):
    check(f"#if A\nexport\n#{branch}\nmodule M;\n#endif", ("module", "module-impl", "M", CONDITIONAL, None))


@pytest.mark.parametrize("branch", ["else", "elif X", "elifdef X", "elifndef X"])
def test_conditional_computed_import(branch):
    check(f"#if 0\nvoid f() {{\n#{branch}\nimport HDR(1);\n#endif",
          ("import", "module-import", "HDR(1)", CONDITIONAL | COMPUTED, None))


@pytest.mark.parametrize("branch", ["else", "elif X", "elifdef X", "elifndef X"])
def test_exclusive_operands_never_merge(branch):
    ops, errors = scan_cpp_ops(f"export module\n#ifdef A\nM\n#{branch}\nN\n#endif\n;")
    assert not ops and [(e.cause, e.line_or_none) for e in errors] == [("cpp-incomplete-declaration", 1)]


def test_conditional_exit_context():
    check("for (\n#if 0\n/*c*/\n#endif\nimport x; ; ) {}")
    check("export\n#if 0\nx\n#endif\nmodule M;", ("module", "module-impl", "M", EXPORTED, None))
    check("int\n#if A\nexport\n#else\n#endif\nmodule M;")
    check("int\n#if A\na;\n#else\nb\n#endif\nimport GET(1);",
          ("import", "module-import", "GET(1)", COMPUTED, None))


@pytest.mark.parametrize("gap", ["/*c*/ " * 33, "/*" + "a" * 17000 + "*/"], ids=["comments", "long"])
def test_contextual_assignment_trivia(gap):
    check(f"void f(int import) {{ if (true) import {gap} = 1; }}")


def test_contextual_label():
    check("void f() { int x = 1; import: x; }")
    check("void f(int x) { import: x; }")


def test_contextual_comparison():
    check("void f(int import, int x) { import <" + " " * 16400 + "x; }")


@pytest.mark.parametrize("operand", ["M." * 33 + "N", "M" + " " * 16400, '"' + "x" * 16400],
                         ids=["steps", "gap", "quote"])
def test_contextual_operand_limit(operand):
    ops, errors = scan_cpp_ops("API_BEGIN import " + operand + ";")
    assert not ops and errors[0].cause in ("cpp-incomplete-declaration", "cpp-unterminated-header")


@pytest.mark.parametrize("prefix", [
    "REGISTER_LOG(ui,\n#ifdef NDEBUG\n1)\n#else\n2)\n#endif",
    "static\n#if A\nDEFINE_FLAG(a)\n#else\nDEFINE_FLAG(b)\n#endif",
    "static\n#if A\nDEFINE_FLAG(a)\n#endif",
    "template <typename T>\n#if A\nDEFINE_ID(a)\n#endif",
    "template <typename T>\n#if A\nDEFINE_ID(a)\n#else\nDEFINE_ID(b)\n#endif",
    "static\n#if A\nDEFINE_FLAG(a)\n#else\nint\n#endif",
    "static\n#if A\nint a;\n#else\nint b;\n#endif",
])
def test_import_after_conditional_macro(prefix):
    check(prefix + '\nimport "storage/secret.h";',
          ("import", "header-unit", '"storage/secret.h"', 0, "storage/secret.h"))
    check(prefix + "\nimport storage.secret;", ("import", "module-import", "storage.secret", 0, None))


def incomplete(text, line):
    ops, errors = scan_cpp_ops(text)
    assert [(e.cause, e.line_or_none) for e in errors] == [("cpp-incomplete-declaration", line)]
    return ops


@pytest.mark.parametrize("branch", ["else", "elif 1", "elifdef X", "elifndef X", "endif"])
@pytest.mark.parametrize("pending,following", [
    ("import <cstddef>", 'import "storage/secret.h";'),
    ('import "ui/safe.h"', "import M;"),
    ("export module M", "module N;"),
])
def test_pending_declaration_cannot_leave_arm(branch, pending, following):
    tail = "" if branch == "endif" else "\n#endif"
    incomplete(f"#if 0\n{pending}\n#{branch}\n{following}{tail}", 2)


@pytest.mark.parametrize("branch", ["else", "elif 1", "elifdef X", "elifndef X"])
@pytest.mark.parametrize("end", [";", "#if INNER\n;\n#endif"])
def test_conditional_terminator_with_sibling(branch, end):
    incomplete(f"import M\n#if PICK\n{end}\n#{branch}\n.N;\n#endif", 1)


@pytest.mark.parametrize("head,arm,tail", [
    ("import", "<cstddef>;", '"storage/secret.h";'),
    ("import", '"ui/safe.h";', '"storage/secret.h";'),
    ("import", "<cstddef>;", "<storage/secret.h>;"),
    ("import", "<cstddef>;", "M;"),
    ("export module", ":private;", "M;"),
    ("module", ":private;", "M;"),
    ("import", "<cstddef>", '"storage/secret.h";'),
    ("import", '"ui/safe.h"', '"storage/secret.h";'),
    ("import M", ".N", ".P;"),
])
def test_conditional_operand_cannot_hide_dependency(head, arm, tail):
    text = f"{head}\n#if 0\n{arm}\n#endif\n{tail}"
    assert not incomplete(text, 1)


def test_single_arm_declaration():
    check('import\n#if 1\n"storage/secret.h"\n#endif\n;',
          ("import", "header-unit", '"storage/secret.h"', 0, "storage/secret.h"))
    check('import "h"\n#if 1\n;\n#endif', ("import", "header-unit", '"h"', 0, "h"))
    check("import M\n#if 1\n;\n#endif", ("import", "module-import", "M", 0, None))
    check("export module M\n#if 1\n;\n#endif", ("module", "module-impl", "M", EXPORTED, None))


@pytest.mark.parametrize("second", ['"storage/secret.h"', "<storage/secret.h>", "import M", "module M"])
def test_second_header_or_keyword_invalidates_literal(second):
    ops, errors = scan_cpp_ops(f'import "ui/safe.h" {second};')
    assert not errors and len(ops) == 1
    assert ops[0].literal_or_none is None and ops[0].flags == COMPUTED


def test_nested_tokens_preserve_literal():
    operand = '"h" [[vendor::attr("x", import, module, a < b)]]'
    check(f"import {operand};", ("import", "header-unit", operand, 0, "h"))
    check('#embed "d" prefix("x")', (0, "embed", '"d" prefix("x")', 0, "d"))


@pytest.mark.parametrize("prefix", ["API_BEGIN\n", "#define CLOSE_P )\nvoid f(int x CLOSE_P {}\n"])
@pytest.mark.parametrize("decl,keyword,form,value,flags,lit", [
    ("import <storage/secret.h> A1 A2;", "import", "header-unit", "<storage/secret.h> A1 A2", 0, "storage/secret.h"),
    ("export module M A1 A2;", "module", "module-impl", "M A1 A2", EXPORTED, None),
    ("export module MOD(1);", "module", "module-impl", "MOD(1)", EXPORTED, None),
    ("import M.N X(1);", "import", "module-import", "M.N X(1)", COMPUTED, None),
    ("import <h> X(1);", "import", "header-unit", "<h> X(1)", 0, "h"),
])
def test_contextual_macro_operands(prefix, decl, keyword, form, value, flags, lit):
    check(prefix + decl, (keyword, form, value, flags, lit))


def test_exported_module_call():
    check("export module MOD(1);", ("module", "module-impl", "MOD(1)", EXPORTED, None))
    check("struct module {}; module f();")


def test_import_template_call():
    check("template<int N> int import(int v); void f() { import<1>(2); }")


@pytest.mark.parametrize("operand", ["M", "<storage/secret.h>"])
def test_same_line_macro_semicolon(operand):
    incomplete(f"#define END ;\nAPI_BEGIN import {operand} END int use() {{ return m_val(); }}", 2)


def test_top_level_lookahead_comment_limit():
    incomplete('API_BEGIN\nimport /*' + 'x' * 17000 + '*/ "storage/secret.h";', 2)


_GCC_INCLUDE_CASES = [
    ("plain", '#include "b.h"\n', True),
    ("comment_nl", '#include /*\n*/ "b.h"\n', True),
    ("hash_comment_nl", '#/*\n*/include "b.h"\n', True),
    ("lead_comment_nl", '/*\n*/#include "b.h"\n', True),
    ("splice_ff", '#include \\\f\n"b.h"\n', True),
    ("splice_vt", '#include \\\v\n"b.h"\n', True),
    ("unterminated", '#include /*\n "b.h"\n', False),
    ("in_comment", '/* \n#include "b.h"\n*/\n', False),
    ("define_then_inc", '#define X /*\n*/ 1\n#include "b.h"\n', True),
    ("trailing_code", '#include "b.h" /*\n*/ int q;\n', True),
    ("spliced_kw_comment_nl", '#inc\\\nlude /*\n*/ "b.h"\n', True),
    ("spliced_kw_ff_comment_nl", '#inc\\\f\nlude /*\n*/ "b.h"\n', True),
    ("both_comments_nl", '#/*\n*/include/*\n*/"b.h"\n', True),
    ("comment_inside_kw", '#inc/*c*/lude /*\n*/ "b.h"\n', False),
    ("line_comment_splice_ff", '// comment \\\f\n#include "b.h"\n', False),
    ("line_comment_splice_vt", '// comment \\\v\n#include "b.h"\n', False),
]


@pytest.mark.parametrize("name,src,want_edge", _GCC_INCLUDE_CASES, ids=[c[0] for c in _GCC_INCLUDE_CASES])
@pytest.mark.parametrize("ext", [".h", ".c", ".cpp"])
def test_cpp_scan_matches_gcc_include_comments_and_vt_ff_splices(name, src, want_edge, ext):
    from goodfence.langs.cpp import scan_cpp

    a_rel = f"a{ext}"
    _, _, _, graphs, _ = scan_cpp({a_rel: src, "b.h": f'#include "{a_rel}"\nint b;\n'})
    edges = graphs["cpp:root"].edges[a_rel]
    assert ("b.h" in edges) is want_edge, f"{name} ({ext}): got {edges}"
    ops, _ = scan_cpp_ops(src.encode())
    assert any(op.literal_or_none == "b.h" for op in ops) is want_edge


def test_cpp_include_trailing_multiline_comment_stays_separate():
    from goodfence.langs._cfamily_lex import lex_cfamily

    toks = lex_cfamily('#include "b.h" /*\n*/ int q;\n', cpp_raw_strings=True, preproc_lines=True)
    assert [(t.kind, t.raw) for t in toks] == [
        ("PREPROC", '#include "b.h" '), ("COMMENT", "/*\n*/"), ("IDENT", "int"), ("IDENT", "q"), ("OP", ";"),
    ]
    toks2 = lex_cfamily('#include /*\n*/ "b.h" /*\n*/ int q;\n', cpp_raw_strings=True, preproc_lines=True)
    assert [(t.kind, t.raw) for t in toks2] == [
        ("PREPROC", '#include /*\n*/ "b.h" '), ("COMMENT", "/*\n*/"), ("IDENT", "int"), ("IDENT", "q"), ("OP", ";"),
    ]
    toks3 = lex_cfamily('#define X /*\n*/ 1\n', cpp_raw_strings=True, preproc_lines=True)
    assert [(t.kind, t.raw) for t in toks3] == [("PREPROC", "#define X "), ("COMMENT", "/*\n*/"), ("NUM", "1")]
    toks4 = lex_cfamily('#include_next /*\n*/ "b.h"\n', cpp_raw_strings=True, preproc_lines=True)
    assert [(t.kind, t.raw) for t in toks4] == [("PREPROC", "#include_next "), ("COMMENT", "/*\n*/"), ("STR", '"b.h"')]


def test_cpp_include_8000_comments_linear_time():
    import time
    from goodfence.langs.cpp import scan_cpp

    cases = [
        '#include ' + '/*\n*/' * 8000 + ' "b.h"\n',
        '#' + '/*a*/' * 4000 + 'include' + '/*\n*/' * 4000 + ' "b.h"\n',
    ]
    for src in cases:
        t0 = time.process_time()
        _, _, _, graphs, _ = scan_cpp({"a.h": src, "b.h": '#include "a.h"\n'})
        elapsed = time.process_time() - t0
        assert graphs["cpp:root"].edges["a.h"] == ("b.h",)
        assert elapsed < 0.15, f"8,000-comment scan used {elapsed:.3f}s of CPU (must be < 0.15s)"


def _check_clang(tmp):
    """Run separately with python -m tests.test_cpp_scan outside the hermetic pytest process."""
    import subprocess

    clang = ["/usr/bin/clang", "-std=c++20"]
    (tmp / "real.h").touch()
    (tmp / "M.cppm").write_text("export module M;\nexport int value();\n")
    subprocess.run([*clang, "--precompile", "M.cppm", "-o", "M.pcm"], cwd=tmp, check=True)
    for space in UNICODE_SPACE:
        text = f'#define X __has_include(<thing)\n{space}{REAL}\n_Pragma("GCC diagnostic push")\nimport M;\n'
        (tmp / "case.cpp").write_text(text + "int x = value();\n")
        result = subprocess.run([*clang, "-c", "-MMD", "-fmodule-file=M=M.pcm", "case.cpp"],
                                cwd=tmp, check=True, capture_output=True, text=True)
        assert "-Wunicode-whitespace" in result.stderr and "real.h" in (tmp / "case.d").read_text()
        check(text, inc(REAL), ("import", "module-import", "M", 0, None))


if __name__ == "__main__":
    from pathlib import Path
    from tempfile import TemporaryDirectory

    with TemporaryDirectory() as directory:
        _check_clang(Path(directory))
