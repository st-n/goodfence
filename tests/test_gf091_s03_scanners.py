"""Regression witnesses for the C/C++ preprocessing and TypeScript scanners."""

import pytest

from goodfence.langs._cfamily_lex import lex_cfamily
from goodfence.langs._cpp_scan import scan_cpp_ops
from goodfence.model import CPP_OP_CONDITIONAL, CPP_OP_EXPORTED, CppLayerOp, ErrorFact, LayerSite
from tests.test_layers_jsts import scan


_OPERATORS = (
    "and and_eq bitand bitor compl not not_eq or or_eq xor xor_eq "
    "&& &= != || |= ^= -> :: < <= > >="
).split()


@pytest.mark.parametrize("op", _OPERATORS)
@pytest.mark.parametrize("keyword", ["import", "module"])
def test_operator_before_contextual_identifier(op, keyword):
    tail = f"{keyword} foo;"
    assert scan_cpp_ops(f"return x {op} {tail}") == ((), ())
    # A single open arm would enable speculative module recognition after the join.
    assert scan_cpp_ops(f"return\n#if A\nx {op}\n#else\ny +\n#endif\n{tail}") == ((), ())
    assert scan_cpp_ops(f"x\n#if A\n+\n#else\n{op}\n#endif\n{tail}") == ((), ())


@pytest.mark.parametrize("prefix", [
    "x and y; ", "void f() { return not x; }\n",
    "static\n#if A\nx and\n#else\nBEGIN()\n#endif\n",
    "static\n#if A\nx;\n#else\ny or_eq\n#endif\n",
    "#if A\nx and\n#endif\n",
])
def test_real_declarations_after_operator_or_open_join(prefix):
    ops, errors = scan_cpp_ops(prefix + "import M; export module X; export import <h>;")
    assert not errors
    assert [(op.form, op.operand, op.flags) for op in ops] == [
        ("cpp-module-import", "M", 0),
        ("cpp-module-impl", "X", CPP_OP_EXPORTED),
        ("cpp-header-unit", "<h>", CPP_OP_EXPORTED),
    ]


@pytest.mark.parametrize("prefix", ["R", "u8R", "uR", "UR", "LR"])
@pytest.mark.parametrize("as_bytes", [False, True])
def test_c_and_uppercase_C_distinct(prefix, as_bytes):
    text = (f'#define {prefix} ""\nconst char *a = {prefix}"(x";\n'
            '#include "secret.h"\nconst char *b = ")";')
    source = text.encode() if as_bytes else text
    include = CppLayerOp("cpp-include", 3, text.index("#include"), "quote", '"secret.h"', "secret.h", 0)
    assert scan_cpp_ops(source, dialect="c") == ((include,), ())
    assert scan_cpp_ops(source, dialect="cpp") == ((), ())
    assert scan_cpp_ops(source) == ((), ())


def test_c_dialect_in_speculative_cursor():
    # A quoted C token after R invalidates the speculative head. A C++ raw
    # string would consume the full lookahead window before finding the close.
    text = 'API_BEGIN import R"(x";\n#include "secret.h"\n' + " " * 17000 + '")";'
    ops, errors = scan_cpp_ops(text, dialect="c")
    assert not errors
    assert [op.literal_or_none for op in ops] == ["secret.h"]
    with pytest.raises(ValueError):
        scan_cpp_ops(text, dialect="C")


@pytest.mark.parametrize("body", [
    "#if 0\n<cstddef>\n#endif\n#if 1\nM\n#endif",
    "#if A\n#if B\n<foo.h>\n#endif\nM\n#endif",
    "#if A\n#if B\n<foo.h>\n#endif\n#endif\nM",
    "#if A\nM\n#endif\n[[deprecated]]",
    "#if A\nM\n#endif\n<:<:deprecated:>:>",
    "#if A\nM\n#endif\n= 1",
    "#if A\n:\n#endif\nreturn",
    "#if A\nF(\n#endif\n;)",
    "#if A\n<foo.h>\n#endif\n#if B\n;\n#endif",
    "#if A\n<foo.h>\n#else\n#endif\nM",
    "#if A\n#if B\nM\n#endif\n#else\nN\n#endif",
    *(f"#if A\n<h>\n#{branch}\nM\n#endif" for branch in ("else", "elif B", "elifdef B", "elifndef B")),
])
def test_contributing_conditional_seals_import(body):
    source = f"// first line\nexport import\n{body}\n;"
    assert scan_cpp_ops(source) == ((), (ErrorFact("cpp-incomplete-declaration", 2),))


@pytest.mark.parametrize("source", [
    "#if A\nimport M\n#endif\n;",
    "#if A\nimport M\n#else\nimport N;\n#endif",
    "import\n#if A\n;\n#else\nM\n#endif\n;",
    "import\n#if A\n#elif B\n;\n#endif\nM;",
    "import M\n#if A\n;\n#else\n.N;\n#endif",
    "import M\n#if A\n#else\n;\n#endif\n.N;",
    "import M\n#if A\n#if B\n;\n#endif\n#elif C\n.N;\n#endif",
    "module\n#if A\nM\n#endif\n(x);",
])
def test_cross_arm_start_or_asymmetric_termination(source):
    line = 2 if source.startswith("#if") else 1
    assert scan_cpp_ops(source) == ((), (ErrorFact("cpp-incomplete-declaration", line),))


@pytest.mark.parametrize("body", [
    "#if A\n#endif\nM",
    "#if A\n/*empty*/\n#elif B\n#else\n#endif\nM",
    "#if A\n#if B\n#endif\nM\n#endif",
    "#if A\n#if B\nM\n#endif\n#endif",
    "#if A\nM\n#else\n#endif",
    "#if A\n#else\nM\n#endif",
    "#if A\nM\n#endif\n/* gap */\n#if B\n#endif",
])
def test_single_contributing_arm_and_new_generation(body):
    source = f"#if OUTER\nimport\n{body}\n;\nimport N;\n#endif\nimport P;"
    ops, errors = scan_cpp_ops(source)
    assert not errors
    assert [(op.operand, op.flags) for op in ops] == [
        ("M", CPP_OP_CONDITIONAL), ("N", CPP_OP_CONDITIONAL), ("P", 0),
    ]


def test_asymmetric_termination_preserves_independent_directives():
    source = '#include "before"\nimport M\n#if A\n;\n#include "inside"\n#else\n.N;\n#endif'
    ops, errors = scan_cpp_ops(source)
    assert errors == (ErrorFact("cpp-incomplete-declaration", 2),)
    assert [op.literal_or_none for op in ops] == ["before", "inside"]


_LOADS = '{ require(Y); require("pkg"); }'


def _check_runtime(source):
    sink = scan({"app.ts": source})
    assert not sink.errors
    assert [ref.site for ref in sink.refs] == [
        LayerSite("app.ts", source.count("\n", 0, offset) + 1, offset, "js-load", "require")
        for offset in (source.index("require(Y)"), source.index('require("pkg")'))
    ]
    computed, literal = sink.refs
    assert computed.raw_operand == r'["require","[[\"IDENT\",\"Y\"]]"]'
    assert [c.kind for c in computed.candidates] == ["unresolved"]
    assert literal.raw_operand == '["require","pkg"]'
    assert [(c.kind, c.target) for c in literal.candidates] == [("external", "pkg")]


@pytest.mark.parametrize("annotation", ["asserts is is", "asserts asserts is", "asserts x is Foo", "asserts x"])
@pytest.mark.parametrize("expression", [
    "FUNC && (1)", "FUNC && ((1))", "(FUNC) && (1)", "((FUNC && (1)))",
    "choose(FUNC) && (1)", "FUNC && (test ? (1) : (2))",
])
def test_case_delimiter_after_assertion_signature(annotation, expression):
    label = expression.replace("FUNC", f"function(): {annotation} {{}}")
    _check_runtime(f"switch (1) {{ case {label}: {_LOADS} }}")


@pytest.mark.parametrize("annotation", ["asserts is is", "asserts asserts is"])
def test_ambiguous_assertion_body_inside_label(annotation):
    _check_runtime(f"switch (1) {{ case function(): {annotation} {_LOADS} && (1): break; }}")
    _check_runtime(f"const check = (function(): {annotation} {_LOADS});")
    label = f"function(): {annotation} {{ require(z): void }} {{}}"
    _check_runtime(f"switch (1) {{ case {label} && (1): {_LOADS} }}")


@pytest.mark.parametrize("source", [
    'declare function check(x: unknown): asserts x is import("pkg").T;',
    'type Check = (x: unknown) => asserts x is import("pkg").T;',
    'switch (1) { case function(x): asserts x is import("pkg").T {} && (1): break; }',
])
def test_assertion_import_type(source):
    sink = scan({"app.ts": source})
    assert not sink.errors
    assert [(r.site.form, r.site.provenance, r.raw_operand) for r in sink.refs] == [
        ("js-import", "type-only", "pkg"),
    ]


@pytest.mark.parametrize("annotation", ["asserts x", "asserts x is Foo", "asserts x is { require(z): void }"])
def test_assertion_signature_ends_at_body(annotation):
    _check_runtime(f"function f(x: unknown): {annotation} {_LOADS}")
    _check_runtime(f"const f = (x: unknown): {annotation} => {_LOADS};")


@pytest.mark.parametrize("source", [
    "declare function f(is: unknown): asserts is is { require(z): void };",
    "interface I { f(x: unknown): asserts x is { require(z): void }; }",
    "type Check = (asserts: unknown) => asserts asserts is { require(z): void };",
])
def test_assertion_object_type_members(source):
    sink = scan({"app.ts": source})
    assert not sink.errors and not sink.refs


class _CountedSource(str):
    """Count character visits, including spans searched in C by str.find."""

    work = 0

    def __getitem__(self, key):
        result = super().__getitem__(key)
        self.work += len(result)
        return result

    def startswith(self, prefix, start=0, end=None):
        self.work += 1
        return super().startswith(prefix, start, end)

    def find(self, sub, start=0, end=None):
        hit = super().find(sub, start, end)
        stop = hit if hit >= 0 else len(self) if end is None else min(len(self), end)
        self.work += max(0, stop - start) + 1
        return hit


def _lookahead_work(unit, n):
    swift = unit == "#/a "
    source = _CountedSource(("" if swift else "x = ") + unit * n)
    if swift:
        tokens = lex_cfamily(source, swift_strings=True, nested_block_comments=True)
    else:
        tokens = lex_cfamily(source, jsx=True, typescript=True, template_strings=True,
                             js_regex_literals=True, single_quote_string=True)
    assert len(tokens) >= n and source.work >= n
    return source.work


@pytest.mark.parametrize("unit", [";<a>(b);\n", "<a>(", "<p>/*</p>;", "#/a "])
def test_paired_lookahead_work(unit):
    n = 2000
    small = _lookahead_work(unit, n)
    large = _lookahead_work(unit, 2 * n)
    assert large <= 2.2 * small + 64
