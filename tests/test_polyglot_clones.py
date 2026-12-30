"""Polyglot clone detection and local-renaming evasion resistance tests across all 7 languages."""

from __future__ import annotations

import hashlib
import json
import tempfile
from dataclasses import asdict
from pathlib import Path

import pytest

from goodfence.baseline import BASELINE_REL, format_baseline_toml
from goodfence.cli import main as cli_main
from goodfence.clones import detect_clones, evaluate_clones
from goodfence.langs import _cfamily
from goodfence.langs.registry import scan_files
from goodfence.langs.cpp import scan_cpp
from goodfence.langs.csharp import scan_csharp
from goodfence.langs.jsts import scan_jsts
from goodfence.langs.mobile import scan_mobile
from goodfence.langs.rust import lex_rust
from goodfence.model import CloneFamily
from tests._kit import git_commit_all, git_init_and_commit, run_check_json


def _rust_body(var_a: str, var_b: str, acc: str) -> str:
    lines = [f"    let mut {acc}: i64 = {var_a}.scale_factor() + {var_b}.offset_bias();"]
    for k in range(1, 16):
        lines.append(
            f"    if {acc}.wrapping_add({k}) > {var_a}.limit_{k}() {{ "
            f"{acc} = {acc}.saturating_mul({var_b}.weight_{k}()) + {var_a}.bias_{k}(); }}"
        )
    lines.append(f"    {acc}.clamp_range({var_a}.min_val(), {var_b}.max_val())")
    return "\n".join(lines)


def _python_body(var_a: str, var_b: str, acc: str) -> str:
    lines = [f"    {acc} = {var_a}.scale_factor() + {var_b}.offset_bias()"]
    for k in range(1, 16):
        lines.append(
            f"    if {acc} + {k} > {var_a}.limit_{k}():\n"
            f"        {acc} = ({acc} * {var_b}.weight_{k}()) + {var_a}.bias_{k}()"
        )
    lines.append(f"    return {acc}.clamp_range({var_a}.min_val(), {var_b}.max_val())")
    return "\n".join(lines)


def _cpp_body(var_a: str, var_b: str, acc: str) -> str:
    lines = [f"    long {acc} = {var_a}.scale_factor() + {var_b}.offset_bias();"]
    for k in range(1, 16):
        lines.append(
            f"    if ({acc} + {k} > {var_a}.limit_{k}()) {{ "
            f"{acc} = {acc} * {var_b}.weight_{k}() + {var_a}.bias_{k}(); }}"
        )
    lines.append(f"    return {acc}.clamp_range({var_a}.min_val(), {var_b}.max_val());")
    return "\n".join(lines)


def _csharp_body(var_a: str, var_b: str, acc: str) -> str:
    lines = [f"        long {acc} = {var_a}.ScaleFactor() + {var_b}.OffsetBias();"]
    for k in range(1, 16):
        lines.append(
            f"        if ({acc} + {k} > {var_a}.Limit{k}()) {{ "
            f"{acc} = {acc} * {var_b}.Weight{k}() + {var_a}.Bias{k}(); }}"
        )
    lines.append(f"        return {acc}.ClampRange({var_a}.MinVal(), {var_b}.MaxVal());")
    return "\n".join(lines)


def _jsts_body(var_a: str, var_b: str, acc: str) -> str:
    lines = [f"  let {acc} = {var_a}.scaleFactor() + {var_b}.offsetBias();"]
    for k in range(1, 16):
        lines.append(
            f"  if ({acc} + {k} > {var_a}.limit{k}()) {{ "
            f"{acc} = {acc} * {var_b}.weight{k}() + {var_a}.bias{k}(); }}"
        )
    lines.append(f"  return {acc}.clampRange({var_a}.minVal(), {var_b}.maxVal());")
    return "\n".join(lines)


def _swift_body(var_a: str, var_b: str, acc: str) -> str:
    lines = [f"    var {acc} = {var_a}.scaleFactor() + {var_b}.offsetBias()"]
    for k in range(1, 16):
        lines.append(
            f"    if {acc} + {k} > {var_a}.limit{k}() {{ "
            f"{acc} = {acc} * {var_b}.weight{k}() + {var_a}.bias{k}() }}"
        )
    lines.append(f"    return {acc}.clampRange({var_a}.minVal(), {var_b}.maxVal())")
    return "\n".join(lines)


def _kotlin_body(var_a: str, var_b: str, acc: str) -> str:
    lines = [f"    var {acc} = {var_a}.scaleFactor() + {var_b}.offsetBias()"]
    for k in range(1, 16):
        lines.append(
            f"    if ({acc} + {k} > {var_a}.limit{k}()) {{ "
            f"{acc} = {acc} * {var_b}.weight{k}() + {var_a}.bias{k}() }}"
        )
    lines.append(f"    return {acc}.clampRange({var_a}.minVal(), {var_b}.maxVal())")
    return "\n".join(lines)


LANG_CASES = [
    (
        "rust",
        "crates/demo/src/lib.rs",
        f"pub fn compute_alpha(lhs: &State, rhs: &State) -> i64 {{\n{_rust_body('lhs', 'rhs', 'total')}\n}}\n",
        f"\npub fn compute_beta(p1: &State, p2: &State) -> i64 {{\n{_rust_body('p1', 'p2', 'result_val')}\n}}\n",
    ),
    (
        "python",
        "pkg/calc.py",
        f"def compute_alpha(lhs, rhs):\n{_python_body('lhs', 'rhs', 'total')}\n",
        f"\ndef compute_beta(renamed_x, renamed_y):\n{_python_body('renamed_x', 'renamed_y', 'accum_out')}\n",
    ),
    (
        "cpp",
        "src/calc.cpp",
        f"long compute_alpha(State lhs, State rhs) {{\n{_cpp_body('lhs', 'rhs', 'total')}\n}}\n",
        f"\nlong compute_beta(State p1, State p2) {{\n{_cpp_body('p1', 'p2', 'sum_val')}\n}}\n",
    ),
    (
        "csharp",
        "App/Calc.cs",
        f"namespace App {{\npublic class Calc {{\n    public long ComputeAlpha(State lhs, State rhs) {{\n{_csharp_body('lhs', 'rhs', 'total')}\n    }}\n",
        f"    public long ComputeBeta(State xArg, State yArg) {{\n{_csharp_body('xArg', 'yArg', 'accumVal')}\n    }}\n}}\n}}\n",
    ),
    (
        "jsts",
        "web/calc.ts",
        f"export function computeAlpha(lhs: State, rhs: State): number {{\n{_jsts_body('lhs', 'rhs', 'total')}\n}}\n",
        f"\nexport const computeBeta = (arg1: State, arg2: State): number => {{\n{_jsts_body('arg1', 'arg2', 'finalSum')}\n}};\n",
    ),
    (
        "swift",
        "Sources/Core/Calc.swift",
        f"func computeAlpha(lhs: State, rhs: State) -> Int {{\n{_swift_body('lhs', 'rhs', 'total')}\n}}\n",
        f"\nfunc computeBeta(first: State, second: State) -> Int {{\n{_swift_body('first', 'second', 'outSum')}\n}}\n",
    ),
    (
        "kotlin",
        "app/Calc.kt",
        f"package app.core\nfun computeAlpha(lhs: State, rhs: State): Long {{\n{_kotlin_body('lhs', 'rhs', 'total')}\n}}\n",
        f"\nfun computeBeta(first: State, second: State): Long {{\n{_kotlin_body('first', 'second', 'outSum')}\n}}\n",
    ),
]


@pytest.mark.parametrize("lexer", [_cfamily.lex_cfamily, lex_rust])
def test_lexer_tokens_use_slots(lexer) -> None:
    token, = lexer("name")
    assert not hasattr(token, "__dict__")


def test_polyglot_detector_golden_digest() -> None:
    files = {rel: initial + suffix for _, rel, initial, suffix in LANG_CASES}
    functions = sorted(scan_files(files).functions, key=lambda fn: fn.fn_id)
    families = sorted(detect_clones(functions), key=lambda family: family.id)
    assert {fn.lang for fn in functions} == {lang for lang, *_ in LANG_CASES}
    assert len(families) == 7
    payload = {
        "functions": [asdict(fn) for fn in functions],
        "families": [asdict(family) for family in families],
    }
    for function in payload["functions"]:
        del function["line"]
    for family in payload["families"]:
        del family["site"]
    canonical = json.dumps(payload, default=bytes.hex, sort_keys=True, separators=(",", ":")).encode("ascii")
    # goodfence/2 units. The goodfence/1 digest (1de83315..., v0.5.1 4218eef) is pinned in test_detector_migration.py.
    assert hashlib.sha256(canonical).hexdigest() == "b781afcc49d18b607a5603dc4fc890b5fc5ec356b04aea452759ebfe906becc9"
    assert {
        rel: [fn.line for fn in functions if fn.rel_path == rel] for rel in files
    } == {
        "App/Calc.cs": [3, 22],
        "Sources/Core/Calc.swift": [1, 21],
        "app/Calc.kt": [2, 22],
        "crates/demo/src/lib.rs": [1, 21],
        "pkg/calc.py": [1, 35],
        "src/calc.cpp": [1, 21],
        "web/calc.ts": [1, 21],
    }
    by_id = {fn.fn_id: (fn.rel_path, fn.line) for fn in functions}
    assert [family.site for family in families] == [by_id[family.members[0]] for family in families]


@pytest.mark.parametrize(("rel", "src", "declarations"), [
    ("p/m.py", "@dec1\n@dec2(\n    1)\ndef f():\n    return 1\n", {"f": 4}),
    ("src/lib.rs", "\npub\nunsafe\nasync\nfn f() -> i32 { 1 }\n", {"f": 5}),
    ("App/M.cs", "class C {\n    int\n    M() => 1;\n\n    int\n    M(\n        int x) { return x; }\n}\n",
     {"C::M": 6, "C::M#2": 3}),
    ("src/m.ts", "\nconst f = async\n<T>(x: T): Promise<T> => { return x; };\n", {"f": 2}),
    ("src/m.cpp", "\nint\nf(\n    int x) { return x; }\n", {"f": 3}),
    ("Sources/Core/M.swift", "\npublic\nfunc f(\n    x: Int) -> Int { return x }\n", {"f": 3}),
    ("app/M.kt", "package app\n\nprivate\nfun f(\n    x: Int): Int = x\n", {"f": 4}),
])
def test_multiline_clone_declaration_lines(rel, src, declarations) -> None:
    functions = scan_files({rel: src}).functions
    assert {fn.fn_id.removeprefix(rel + "::"): fn.line for fn in functions} == declarations


@pytest.mark.parametrize("grown", [False, True], ids=["new", "grown"])
def test_clone_location_keeps_colons_in_path(tmp_path, capsys, grown) -> None:
    _, _, initial, suffix = next(case for case in LANG_CASES if case[0] == "python")
    rel = "p/dir::unit.py"
    src = "\n# Declaration site\n\n" + initial + suffix
    family, = detect_clones(scan_files({rel: src}).functions)
    rows = [CloneFamily(family.id, family.tokens - 1, family.members)] if grown else []
    git_init_and_commit(tmp_path, {BASELINE_REL: format_baseline_toml(rows, {}, {})})
    (tmp_path / "p").mkdir()
    (tmp_path / rel).write_text(src, encoding="utf-8")

    rc, data = run_check_json(tmp_path, "--target", "HEAD", capsys=capsys)
    assert rc == 2 and "nonportable Git path" in data["error"]
    findings, _ = evaluate_clones([family], rows, [])
    assert [(f.rule, f.file, f.line) for f in findings] == [
        ("goodfence-clone-grown" if grown else "goodfence-clone-new", rel, 4),
    ]


@pytest.mark.parametrize("lang_label,rel_path,initial_src,clone_suffix", LANG_CASES)
def test_clone_detection_resists_local_renaming(
    lang_label: str, rel_path: str, initial_src: str, clone_suffix: str, capsys
) -> None:
    """Injects a renamed-variable clone in each language and verifies `goodfence-clone-new` HARD FAIL."""
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        base_src = initial_src + ("}\n}\n" if lang_label == "csharp" else "")
        git_init_and_commit(root, {rel_path: base_src})
        assert cli_main(["init", "--root", str(root)]) == 0
        capsys.readouterr()
        git_commit_all(root, "add baseline")

        rc_clean, data_clean = run_check_json(root, "--base", "HEAD", capsys=capsys)
        assert rc_clean == 0, f"{lang_label} clean baseline failed: {data_clean}"

        mutated = initial_src + clone_suffix
        (root / rel_path).write_text(mutated, encoding="utf-8")
        rc_mut, data_mut = run_check_json(root, "--base", "HEAD", capsys=capsys)
        assert rc_mut == 1, f"{lang_label} clone mutant escaped: {data_mut}"
        rules = {f["rule"] for f in data_mut["findings"]}
        assert "goodfence-clone-new" in rules, f"{lang_label} expected goodfence-clone-new, got {rules}"


def test_cpp_macro_boundaries_and_function_suffixes() -> None:
    rel = "actions.h"
    src = """
GTEST_DISABLE_MSC_WARNINGS_PUSH_(4100)
namespace testing {
    struct RE {
        RE(int x) GTEST_LOCK_EXCLUDED_(mu) : regex_{x}, valid_(x > 0) { build(); }
        int operator()(int x) const & noexcept(check(x)) { call(); }
        void read() GTEST_EXCLUSIVE_LOCK_REQUIRED_(mu) { read_impl(); }
    };
    GTEST_DISABLE_MSC_WARNINGS_POP_()
    FACTORY() { construct(); }
    FMT_PRAGMA_GCC(pop_options)
    template<class T> auto compose() -> List<List<T>> requires requires { T::x; } && Ready<T> { compose_impl(); }
    template<> void append<int>() throw() [[deprecated]] { append_impl(); }
}
"""
    funcs, *_ = scan_cpp({rel: src})
    assert [(f.fn_id.removeprefix(rel + "::"), f.body_tokens) for f in funcs] == [
        ("testing::RE::RE", 4), ("testing::RE::operator", 4), ("testing::RE::read", 4),
        ("testing::FACTORY", 4), ("testing::compose", 4), ("testing::append", 4),
    ]


def test_cpp_split_conditional_headers_and_balanced_alternatives() -> None:
    src = """
#ifdef FEATURES
# ifdef WIN
int _tmain() {
# else
int main() {
# endif
    start();
}
#elifdef OTHER
void alt() { other(); }
#else
void fallback() { fallback_impl(); }
#endif
#if 0
int disabled(
#elifndef OLD
int selected(
#else
int last(
#endif
int argc) { chosen(); }
#ifdef ONLY
void solo() {
#endif
    only();
}
#if 0
void left() {}
#else
void right() {}
#endif
void eof() { done(); }
"""
    funcs, *_ = scan_cpp({"main.cc": src})
    assert [(f.fn_id, f.body_tokens) for f in funcs] == [
        ("main.cc::_tmain", 4), ("main.cc::alt", 4), ("main.cc::fallback", 4),
        ("main.cc::selected", 4), ("main.cc::solo", 4), ("main.cc::left", 0),
        ("main.cc::right", 0), ("main.cc::eof", 4),
    ]


def test_cpp_preprocessor_nolint_only_in_comments() -> None:
    src = (
        '#include "api.h" // NOLINT(include)\n'
        '#define NOTE "/* NOLINT */"\n'
        '#ifdef NOLINT\n'
        '#define RAW R"x(// NOLINT(raw))x" \\\n'
        '    /* NOLINT(continued) */\n'
        '#endif\n'
    )
    *_, hits = scan_cpp({"main.cc": src})
    assert [(h.kind, h.line, h.lint) for h in hits] == [("NOLINT", 1, "include"), ("NOLINT", 5, "continued")]


@pytest.mark.parametrize("kind", ["record", "record class", "record struct"])
def test_csharp_record_method_headers(kind: str) -> None:
    src = kind + """ Name(int Value) {
    object Map() { return Value; }
    object NS.IFace<List<int>>.Method() { return Value; }
    DateTimeOffset? BuildDate() { return null; }
    Result MapCore<A, B>(A a) where A : B { return Convert(a); }
    public static (A, B) Scratchpad() { return default; }
    Bar Factory() => new Bar { Value = 1 };
    Bar Nested() => Wrap(Call(), items[Lookup()]) ?? new Bar { Value = 2 };
    Bar Maybe() => obj?.Call() ?? new Bar { Value = 3 };
    Bar Choice() => flag ? Left() : new Bar { Value = 4 };
}"""
    funcs, *_ = scan_csharp({"Model.cs": src})
    assert [(f.fn_id.removeprefix("Model.cs::"), f.body_tokens) for f in funcs] == [
        ("Name::Map", 3), ("Name::Method", 3), ("Name::BuildDate", 3), ("Name::MapCore", 6),
        ("Name::Scratchpad", 3), ("Name::Factory", 7), ("Name::Nested", 21), ("Name::Maybe", 13),
        ("Name::Choice", 13),
    ]


@pytest.mark.parametrize(
    "member",
    [
        "Func<int,int> f = flag ? int (int x) => x : null;",
        "Func<int,int> f = flag ? a + Call() : x => x;",
        "Func<int,int> f = static int (int x) => x;",
        "D d = first ?? Make() ?? new D { X=1 };",
    ],
    ids=["ternary-typed-lambda", "ternary-call", "static-lambda", "field-initializer"],
)
def test_csharp_member_initializers_do_not_look_like_methods(member: str) -> None:
    funcs, *_ = scan_csharp({"M.cs": f"class C {{ {member} void Good() {{}} }}"})
    assert [(f.fn_id, f.body_tokens) for f in funcs] == [("M.cs::C::Good", 0)]


@pytest.mark.parametrize(
    ("src", "expected"),
    [
        ("class P { bool AtOrigin => this is Point(0, 0) { Z: 0 }; int After(){return 1;} }", [("P::After", 3)]),
        ("class C { int Bad() => 1\n int Good() => 1; }", [("C::Good", 1)]),
        ("class C { int Bad() => Foo(1;\n int Good() => 1; }", [("C::Good", 1)]),
        ("class C { int Bad() => 1\n int Good() {return 1;} int Tail()=>2; }", [("C::Good", 3), ("C::Tail", 1)]),
        ("class C { int Bad => 1\n int Good() => 1; }", [("C::Good", 1)]),
        (
            "unsafe class C { int Bad => 0\n int* Good() {return null;} int tail = 1; }",
            [("C::Good", 3)],
        ),
        ("class C { int bad = 1 int Good() {return 2;} int later = 3\n}", [("C::Good", 3)]),
        ("class C { object F() =>\n static int (int x) => x; int Good() => 1; }", [("C::F", 8), ("C::Good", 1)]),
        (
            "class C { object F() =>\n (object)\n int (int x) => x; int Good() => 1; }",
            [("C::F", 10), ("C::Good", 1)],
        ),
        (
            "delegate int D(int x); class C { D F() => (D)\n delegate(int x) {return x;}; }",
            [("C::F", 13)],
        ),
        (
            "class C { object F() =>\n static int (int x) => x < 0 ? 0 : x; int Good() => 1; }",
            [("C::F", 14), ("C::Good", 1)],
        ),
        ("class C { int F() => 7;", [("C::F", 1)]),
        ("class C { int F() => flag ? Call() : x => x; C() : base(1) => Run(); }", [("C::F", 9), ("C::C", 3)]),
        ("class C { int record(){return 1;} void G(){} }", [("C::record", 3), ("C::G", 0)]),
        ("interface I {unsafe int* M();} unsafe class C:I {int* I.M(){return null;}}", [("C::M", 3)]),
    ],
    ids=[
        "property-pattern", "missing-semicolon", "unmatched-paren", "block-sibling", "bad-property",
        "pointer-sibling", "nested-semicolon", "newline-lambda", "cast-lambda", "cast-delegate",
        "newline-lambda-ternary", "unmatched-type", "ternary-and-ctor", "record-name", "pointer-return",
    ],
)
def test_csharp_arrow_boundaries(src: str, expected: list[tuple[str, int]]) -> None:
    funcs, *_ = scan_csharp({"M.cs": src})
    assert [(f.fn_id.removeprefix("M.cs::"), f.body_tokens) for f in funcs] == expected


def test_csharp_getter_lambdas_and_primitive_conversion_operators() -> None:
    src = """
class C {
    object P { get { return flag ? int (int x) => x : null; } }
    object Q { get { return static int (int x) => x; } }
    public static implicit operator string(C c) { return c.Text; }
    public static explicit operator int(C c) => c.Value;
    void Good() {}
}
"""
    funcs, *_ = scan_csharp({"M.cs": src})
    assert [(f.fn_id.removeprefix("M.cs::"), f.body_tokens) for f in funcs] == [
        ("C::string", 5), ("C::Good", 0), ("C::int", 3),
    ]


@pytest.mark.parametrize("missing_semicolons", [False, True], ids=["default-parameters", "missing-semicolons"])
def test_csharp_rhs_scans_visit_at_most_linear_tokens(monkeypatch, missing_semicolons: bool) -> None:
    visit_count = 0
    scan_rhs = _cfamily.cs_rhs_end

    class CountedTokens:
        def __init__(self, toks):
            self.toks = toks

        def __getitem__(self, index):
            nonlocal visit_count
            visit_count += 1
            return self.toks[index]

    def count_rhs_visits(toks, *args):
        return scan_rhs(CountedTokens(toks), *args)

    monkeypatch.setattr(_cfamily, "cs_rhs_end", count_rhs_visits)
    n = 128
    if missing_semicolons:
        assert scan_csharp({"M.cs": "class C {\n" + "int x = 1\n" * n + "}"})[0] == []
        assert 0 < visit_count <= 8 * n
    else:
        params = ", ".join(f"int a{i}=1" for i in range(n))
        assert scan_csharp({"M.cs": f"abstract class C {{ public abstract int F({params}); }}"})[0] == []
        assert visit_count == 0


def test_csharp_arrow_members_preserve_block_body_ids() -> None:
    src = """
class M {
    Func<int,int> _f = x => x + 1;
    Func<int,int> _g = (x) => x + 2;
    Func<int,Task> _h = async (x) => await Run(x);
    static readonly Func<int,int> _s = static (x) => x;
    Func<int,int> _t = int (int x) => x;
    public int Count => _items.Count;
    public int this[int i] => _items[i];
    public int Prop { get => _p; set => _p = Check(value); }
    public string Label => _kind switch { Point(var x, _) => Fmt(x), Kind.A => "a", _ => "?" };
    public int Getter { get { Func<int,int> f = x => x; return f(1); } }
    public event Action E { add => Sub(value); remove => Unsub(value); }
    abstract int NoBody();
    public static M operator +(M a, M b) => a.Add(b);
    ~M() => Clean(this);
    int? Maybe() => null;
    object IEnumerable.GetEnumerator() => GetItems();
    int Dup() => 1;
    int Dup(int a) { return a; }
}
"""
    funcs, *_ = scan_csharp({"M.cs": src})
    assert [(f.fn_id.removeprefix("M.cs::"), f.body_tokens) for f in funcs] == [
        ("M::Dup", 3), ("M::operator+", 6), ("M::M", 4), ("M::Maybe", 1), ("M::GetEnumerator", 3),
        ("M::Dup#2", 1),
    ]


def test_cpp_symbolic_operators_keep_conversion_and_call_ids() -> None:
    src = """
struct V {
    bool operator==(const V& o) const { return x == o.x; }
    V& operator+=(const V& o) { x += o.x; return *this; }
    int operator[](int i) { return data[i]; }
    operator bool() const { return x != 0; }
    int operator()() { return x; }
    void after() { x = 0; }
};
Stream& operator<<(Stream& os, const V& v) { return os << v.x; }
"""
    funcs, *_ = scan_cpp({"V.h": src})
    assert [(f.fn_id.removeprefix("V.h::"), f.body_tokens) for f in funcs] == [
        ("V::operator==", 7), ("V::operator+=", 10), ("V::operator[]", 6), ("V::bool", 5),
        ("V::operator", 3), ("V::after", 4), ("operator<<", 7),
    ]


@pytest.mark.parametrize(
    ("src", "expected"),
    [
        ("struct V {bool operator<(const V& o) const noexcept(true) {return x < o.x;} };", [("V::operator<", 7)]),
        ("template<class T> requires requires(T t) { t.go(); } void run(T t) { t.go(); }", [("run", 6)]),
        ("template<class T> struct S { int a,b; S() requires (sizeof(T)>0) : a{1}, b{2} { a += b; } };", [("S::S", 4)]),
        ("struct X {}; auto make() -> struct X { return {}; }", [("make", 4)]),
        ("template<> bool operator==<int>(int a, int b) { return a == b; }", [("operator==", 5)]),
        (
            "struct V {}; template<class T> V operator+(V,T); template<> V operator+<int>(V v,int) {return v;}",
            [("operator+", 3)],
        ),
        ("template<> int operator<=><int>(V v,int i) {return v.x - i;}", [("operator<=>", 7)]),
        ("template<> int operator->*<int>(V v,int i) {return v.x + i;}", [("operator->*", 7)]),
        ("struct V { template<> int operator()<int>(int i) {return i;} };", [("V::operator", 3)]),
    ],
    ids=[
        "noexcept-operator", "requires-expression", "constrained-ctor", "elaborated-return-type",
        "specialized-equal", "specialized-plus", "specialized-spaceship", "specialized-arrow-star", "specialized-call",
    ],
)
def test_cpp_declarator_boundaries(src: str, expected: list[tuple[str, int]]) -> None:
    funcs, *_ = scan_cpp({"V.h": src})
    assert [(f.fn_id.removeprefix("V.h::"), f.body_tokens) for f in funcs] == expected


def test_cpp_directive_keyword_and_nolint_suffix() -> None:
    src = (
        '#if 1 // #define Fake\n#endif\n'
        '#\tdefine X 1\n'
        '#define S "#pragma GCC diagnostic ignored fake"\n'
        '#\tpragma GCC diagnostic ignored "-Wshadow"\n'
        '// NOLINTEND(bugprone-x)\n'
        '// NOLINTNEXTLINE(bugprone-y)\n'
        '#/**/define Y 1\n'
        '#/* first */ /* second */define Z 1\n'
    )
    _, _, macros, _, hits = scan_cpp({"P.cc": src})
    assert macros == {"P.cc": 4}
    assert [(h.kind, h.line, h.lint) for h in hits] == [
        ("#pragma", 5, '"-Wshadow"'), ("NOLINT", 7, "bugprone-y"),
    ]


def test_csharp_metadata_uses_code_tokens_and_source_lines() -> None:
    files = {
        "src/A.cs": """
/* namespace Wrong { }
using Wrong;
[SuppressMessage("Fake", "Comment")]
*/
namespace /* before name */ A.Core;
class C { string Text = @"namespace Wrong
using Wrong;
[SuppressMessage(""Fake"", ""String"")]"; }
global using Alias = B.More;
[global::System.Diagnostics.CodeAnalysis.SuppressMessage("Usage", "CA(101)")]
class Marked { }
""",
        "src/B.cs": "namespace B;",
        "src/C.cs": "namespace Wrong;",
    }
    _, _, _, graphs, hits = scan_csharp(files)
    graph = graphs["csharp:src"]
    assert graph.nodes == ("A.Core", "B", "Wrong")
    assert graph.edges == {"A.Core": ("B",), "B": (), "Wrong": ()}
    assert [(h.kind, h.line, h.lint) for h in hits] == [("[SuppressMessage]", 11, '"Usage", "CA(101)"')]


def test_csharp_metadata_global_usings_and_attribute_lists() -> None:
    files = {
        "B.cs": "namespace B;",
        "C.cs": "namespace C;",
        "D.cs": "namespace D;",
        "P.cs": """using global::B;
using Alias = global::C;
using static global::D.Tools;
namespace A;
[Obsolete, SuppressMessage("Usage", "CA1")]
[Marker(1, 2),
 global::System.Diagnostics.CodeAnalysis.SuppressMessage("Usage", "CA2"), Another]
class E {}
""",
    }
    _, _, _, graphs, hits = scan_csharp(files)
    assert graphs["csharp:root"].edges == {"A": ("B", "C", "D"), "B": (), "C": (), "D": ()}
    assert [(h.line, h.lint) for h in hits] == [(5, '"Usage", "CA1"'), (7, '"Usage", "CA2"')]


def test_swift_class_method_modifier() -> None:
    funcs, *_ = scan_mobile({"App.swift": "class C { class func make() { work() } }"})
    assert [(f.fn_id, f.body_tokens) for f in funcs] == [("App.swift::C::make", 3)]


def test_kotlin_bodiless_declarations_receivers_and_expression_boundaries() -> None:
    src = """
data class PushPromise<T>(val value: T)
class MainActivity2 : MainActivity()
fun interface Callback {
    fun pending(): Result
    @Override fun run() { execute() }
}
enum class Status { OK; fun label() = name }
val mapping = Boolean::class to BOOLEAN
fun any() { visit() }
class MockResponse {
    fun <T> Receiver<T>.init(x: T): Result =
        build(x)
            .apply { publish(x) }
    fun ((Int) -> Result).cached() = cache!!
    private val next = 1
    fun done() = next
}
expect fun future(): Result
fun eof() { finish() }
"""
    funcs, *_ = scan_mobile({"App.kt": src})
    assert [(f.fn_id.removeprefix("App.kt::"), f.body_tokens) for f in funcs] == [
        ("Callback::run", 3), ("Status::label", 1), ("any", 3), ("MockResponse::init", 12),
        ("MockResponse::cached", 3), ("MockResponse::done", 1), ("eof", 3),
    ]


def test_jsts_semicolon_free_call_and_member_keywords() -> None:
    src = """
obj.class
function before() { work() }
export default memo(Comp)
function after() { work() }
"""
    funcs, *_ = scan_jsts({"View.tsx": src})
    assert [(f.fn_id, f.body_tokens) for f in funcs] == [("View.tsx::before", 3), ("View.tsx::after", 3)]


def test_typescript_return_type_literals_precede_real_bodies() -> None:
    src = """
function cfg(): { a: number } { return build() }
function callback(): () => { a: number } { return build() }
function load(): import("./t").Cfg { return get() }
class C {
    get(): { a: number } | { b: string } & { c: boolean } { return build() }
    generic(): Pair<
        { a: number },
        { b: string }
    > { return build() }
    load(): import("./t").Cfg { return get() }
    asyncLoad(): Promise<import("./t").Cfg> { return get() }
    pick(): T extends string ? { a: number } : { b: string } { return get() }
    items():
        readonly import("./t").Cfg[] { return get() }
}
"""
    funcs, *_ = scan_jsts({"View.ts": src})
    assert [(f.fn_id.removeprefix("View.ts::"), f.body_tokens) for f in funcs] == [
        ("cfg", 4), ("callback", 4), ("load", 4), ("C::get", 4), ("C::generic", 4),
        ("C::load", 4), ("C::asyncLoad", 4), ("C::pick", 4), ("C::items", 4),
    ]


@pytest.mark.parametrize(
    ("src", "expected"),
    [
        ("setup()\nif (ready) { run() }\nfunction real() { work() }", [("real", 3)]),
        (
            "class Panel { @Input() name: string\n ngOnInit() {this.render()}\n after() {work()} }",
            [("Panel::ngOnInit", 5), ("Panel::after", 3)],
        ),
        ("abstract class Base { abstract load(): Promise<void>\n save() {return store()} }", [("Base::save", 4)]),
        ("declare function req(): void\nexport function real() { work() }", [("real", 3)]),
        ("declare function req(): void\nfunction real() { work() }", [("real", 3)]),
        ("declare function req(): void\nabstract class Service {\n run() { work() }\n}", [("Service::run", 3)]),
        ("declare function f(): void\nif (ready) { work() }", []),
        (
            'declare module "picomatch" { function picomatch(pattern: string): Matcher\n}\n'
            'function eof() { work() }',
            [("eof", 3)],
        ),
    ],
    ids=[
        "call", "decorator", "abstract-method", "ambient-export", "ambient-function",
        "ambient-abstract-class", "ambient-if", "ambient-eof",
    ],
)
def test_typescript_bodiless_headers_resume_at_the_next_declaration(src: str, expected: list[tuple[str, int]]) -> None:
    funcs, *_ = scan_jsts({"View.ts": src})
    assert [(f.fn_id.removeprefix("View.ts::"), f.body_tokens) for f in funcs] == expected


def test_swift_bodiless_headers_resume_at_the_next_declaration() -> None:
    src = """
import func Platform.available
public class Service {
    func run() { work() }
}
protocol Shape {
    func area() -> Double
    static var name: String { get }
    func draw()
    mutating func move() { work() }
    func pending()
    @Sendable func ready() { work() }
}
func eof() { work() }
"""
    funcs, *_ = scan_mobile({"App.swift": src})
    assert [(f.fn_id.removeprefix("App.swift::"), f.body_tokens) for f in funcs] == [
        ("Service::run", 3), ("Shape::move", 3), ("Shape::ready", 3), ("eof", 3),
    ]


@pytest.mark.parametrize(
    ("src", "expected"),
    [
        (
            'class Repo\n @app.Inject("db")\n private constructor(private val db: Db) { fun load() = db.load() }',
            [("Repo::load", 5)],
        ),
        (
            "class A { fun cast(x: Any) = x as List<String>\n private fun kept() { work() }\n override fun also() = 2 }",
            [("A::cast", 6), ("A::kept", 3), ("A::also", 1)],
        ),
        (
            "class A { fun cast(x: Any) = x as List<String>\n @Override fun kept() { work() } }",
            [("A::cast", 6), ("A::kept", 3)],
        ),
        ("fun cast(x: Any) = x as List<String>\nprivate fun good() = 1", [("cast", 6), ("good", 1)]),
        ("class A { fun bad() =\n private fun good() = 1 }", [("A::good", 1)]),
        ("fun data(): String =\n value\nfun value() = 1", [("data", 1), ("value", 1)]),
        (
            "fun content(): @Composable () -> Unit { work() }\n"
            "fun wild(): () -> @A Unit { work() }\n fun next() = 1",
            [("content", 3), ("wild", 3), ("next", 1)],
        ),
        ("fun late()\n : Result { work() }", [("late", 3)]),
        ("fun f(x: Boolean) = if(x)\n one()\nelse\n two()\nfun g()=1", [("f", 11), ("g", 1)]),
        ("fun flags() = READ or\n WRITE", [("flags", 3)]),
        ("fun f()=object: Runnable\n{override fun run(){}}\nfun g()=3", [("f", 12), ("g", 1)]),
        ("fun f()=\nfun g()=1", [("g", 1)]),
        ("fun f(): @A String = value()\nfun g()=1", [("f", 3), ("g", 1)]),
        ("val f = fun(x: Int): Int = x+1\nfun anon()=1", [("anon", 1)]),
        ("fun f() = try\n { one() }\n finally\n { two() }\n fun g()=1", [("f", 12), ("g", 1)]),
        ("fun f(x: Int) = when (x)\n { else -> one() }\n fun g()=1", [("f", 11), ("g", 1)]),
        ("fun f() = when\n { else -> one() }\n fun g()=1", [("f", 8), ("g", 1)]),
    ],
    ids=[
        "annotated-constructor", "generic-cast", "annotated-sibling", "modified-sibling",
        "missing-expression-modified-sibling", "contextual-names", "annotated-function-types", "leading-colon",
        "if-else", "infix", "object-body", "missing-expression", "annotated-return", "anonymous-function",
        "try-finally", "when-body", "when-without-subject",
    ],
)
def test_kotlin_multiline_headers_and_expression_boundaries(src: str, expected: list[tuple[str, int]]) -> None:
    funcs, *_ = scan_mobile({"App.kt": src})
    assert [(f.fn_id.removeprefix("App.kt::"), f.body_tokens) for f in funcs] == expected


@pytest.mark.parametrize("opener", ["if (ok(check()))", "while (ok)", "for (const v of /[a]/)", "with (scope)"])
def test_jsts_regex_after_control_parens_preserves_directives(opener):
    src = opener + " /[`]/.test(value);\n// @ts-ignore\nfunction eof() { return true; }"
    tokens = _cfamily.lex_cfamily(src, js_regex_literals=True, template_strings=True)
    assert "/[`]/" in [t.raw for t in tokens if t.kind == "REGEX"]
    funcs, *_, hits = scan_jsts({"main.ts": src})
    assert [f.fn_id for f in funcs] == ["main.ts::eof"]
    assert [(h.line, h.kind) for h in hits] == [(2, "@ts-ignore")]


def test_jsts_division_and_comparison_preserve_directives_and_eof_function():
    src = (
        "const ratio = w as Box<number> / h; // @ts-ignore See `docs\n"
        "function divide(of: number) { return of / 2; // @ts-ignore\n}\n"
        "const compare = x > /[\x60]/.test(text);\n"
        "function eof() { return 1; }"
    )
    tokens = _cfamily.lex_cfamily(src, js_regex_literals=True, template_strings=True, typescript=True)
    assert [t.raw for t in tokens if t.kind == "REGEX"] == ["/[`]/"]
    funcs, *_, hits = scan_jsts({"main.ts": src})
    assert [f.fn_id for f in funcs] == ["main.ts::divide", "main.ts::eof"]
    assert [h.line for h in hits] == [1, 2]


def test_cpp_disabled_unbalanced_branch_and_multiline_comment_pragma():
    src = "int value; /*\n*/ #pragma GCC diagnostic ignored \"-Wunused\"\n#if 0\nint dead() {\n#endif\nint eof() { return 1; }"
    funcs, *_, hits = scan_cpp({"main.cpp": src})
    assert [f.fn_id for f in funcs] == ["main.cpp::eof"]
    assert [(h.line, h.lint) for h in hits] == [(2, '"-Wunused"')]


@pytest.mark.parametrize("balanced", [False, True])
def test_cpp_and_rust_extract_functions_inside_1500_scopes(balanced):
    from goodfence.langs.rust import scan_rust

    depth = 1500
    closes = "}" * depth if balanced else ""
    cpp, *_ = scan_cpp({"a.cpp": "namespace n {\n" * depth + "int leaf() { return 1; }\n" + closes})
    assert [f.fn_id for f in cpp] == ["a.cpp::" + "n::" * depth + "leaf"]
    rust, _, _, graphs, _ = scan_rust({"src/lib.rs": "mod m {\n" * depth + "fn leaf() {}\n" + closes})
    assert [f.fn_id for f in rust] == ["src/lib.rs::" + "mod:m::" * depth + "leaf"]
    assert len(graphs["rust:root"].nodes) == depth + 1


def test_rust_expands_deep_use_groups_with_alias_and_self():
    from goodfence.langs.rust import scan_rust

    src = "mod a {}\nmod b {}\nuse crate::{" + "{" * 1500 + "a::{self as renamed}, b" + "}" * 1500 + "};"
    _, _, _, graphs, _ = scan_rust({"src/lib.rs": src})
    assert graphs["rust:root"].edges["crate"] == ("a", "b")


@pytest.mark.parametrize("filename", ["main.ts", "main.tsx"])
def test_typescript_return_types_and_generic_arrow_bodies(filename):
    src = """
const obj = (x: number): {a: number} => { const a = x + 1; return {a}; };
const generic = <T>(x: T) => { return x; };
function isItem(x: any): x is {id: string} { return typeof x.id === "string"; }
function conditional<T>(x: T): T extends {v: number} ? number : never { return x as never; }
function keys<T>(x: T): keyof {v: T} { return "v"; }
function compare(): typeof Object.is { require(Y); return Object.is; }
"""
    funcs, *_ = scan_jsts({filename: src})
    assert {f.fn_id.split("::")[-1]: f.body_tokens for f in funcs} == {
        "obj": 12, "generic": 3, "isItem": 8, "conditional": 5, "keys": 3, "compare": 10,
    }


def test_typescript_multiline_arrow_uses_name_line() -> None:
    funcs, *_ = scan_jsts({"main.ts": "\nconst f\n= () => { return 1; };\n"})
    fn, = funcs
    assert (fn.fn_id, fn.line) == ("main.ts::f", 2)


def test_kotlin_receiver_and_multiline_expression_boundaries():
    src = """
fun list() = buildList
{
    add(1)
}
fun pair() = 1
    to 2
fun range() = 1 until
    9 downTo 4
    step 2
fun flags() = 1
    and 2
    or 4
fun cast(x: Any) = x as?
    String
fun @Anno("x") String.receiver() = length
fun functionType(): suspend @Composable () -> Unit = { run() }
class H {
    fun anonymous() = object : M
    constructor(x: Int) { setup(x) }
    fun sibling() = 17
}
"""
    funcs, *_ = scan_mobile({"main.kt": src})
    assert {f.fn_id.split("::", 1)[-1]: f.body_tokens for f in funcs} == {
        "list": 7, "pair": 3, "range": 7, "flags": 5, "cast": 4, "receiver": 1,
        "functionType": 5, "H::anonymous": 3, "H::sibling": 1,
    }


def test_csharp_properties_and_attributed_lambda_rhs_are_not_methods():
    src = """
class C {
    int Value { [Auth] get { return await GetAsync() switch { _ => 0 }; } private init {} }
    Func<int, Dto> Factory() => [Auth]
        Dto (int id) => new Dto(id);
    public static C operator checked +(C a, C b) { return a; }
    public static bool operator true(C a) { return true; }
    public static bool operator false(C a) { return false; }
    public static explicit operator Dto?(C a) { return null; }
    public static implicit operator int[](C a) { return new int[0]; }
    public static implicit operator (A, B)(C a) { return default; }
}
"""
    funcs, *_ = scan_csharp({"main.cs": src})
    assert {f.fn_id.rsplit("::", 1)[-1] for f in funcs} == {
        "Factory", "operator checked+", "operator true", "operator false", "Dto", "int", "(A,B)",
    }
    assert next(f.body_tokens for f in funcs if f.fn_id.endswith("::Factory")) == 14


def test_cpp_word_and_conversion_operators():
    src = """
struct V {
    void* operator new(size_t i) { return allocate(i); }
    void* operator new[](size_t i) { return allocate(i); }
    void operator delete(void* p) { release(p); }
    void operator delete[](void* p) { release(p); }
    Awaiter operator co_await() const { return get_awaiter(); }
    operator auto() { return 42; }
    operator const char*() { return data; }
};
"""
    funcs, *_ = scan_cpp({"main.cpp": src})
    assert [f.fn_id.rsplit("::", 1)[-1] for f in funcs] == [
        "operator new", "operator new[]", "operator delete", "operator delete[]", "operator co_await", "auto", "char",
    ]


def test_jsts_failed_regex_scans_each_line_once(monkeypatch):
    from goodfence.langs import _cfamily_lex

    span = _cfamily_lex.js_regex_span
    scans = []

    def record_span(src, start):
        scans.append(start)
        return span(src, start)

    monkeypatch.setattr(_cfamily_lex, "js_regex_span", record_span)
    src = "/[" * 4000 + "\n; /[`]/.test(value);"
    tokens = _cfamily_lex.lex_cfamily(src, js_regex_literals=True)
    assert scans == [0, 8003]
    assert [t.raw for t in tokens if t.kind == "REGEX"] == ["/[`]/"]


def test_jsts_nested_template_expression_capture_keeps_linear_text():
    depth = 1500
    inner = "test.skip('pending', () => {})"
    src = "`${" * depth + inner + "}`" * depth
    expressions = []
    tokens = _cfamily.lex_cfamily(src, template_strings=True, template_expressions=expressions)
    assert len(expressions) == depth
    assert sum(len(token.raw) for expression in expressions for token in expression) <= len(inner)
    assert tokens[0].raw == src


def test_repeated_comparison_initializers_and_ternaries_preserve_eof_functions():
    cpp = "int values[] = {" + ", ".join(f"x<{i}" for i in range(1500)) + "};\nint eof() { return 1; }"
    js = "c ? a = (1) : b\n" * 1500 + "function eof() { return 1; }"
    for scan, rel, src in ((scan_cpp, "a.cpp", cpp), (scan_jsts, "a.js", js)):
        funcs, *_ = scan({rel: src})
        assert [f.fn_id for f in funcs] == [rel + "::eof"]


def test_weighted_clone_chain_requires_strict_progress_and_keeps_first_tie():
    from goodfence.clones import _best_chain

    # Equal i or equal j must not contribute twice. A zero-weight predecessor
    # does not improve a standalone point, even when it comes first.
    points = [(0, 0, 0), (1, 1, 3), (1, 2, 3), (2, 1, 3), (3, 3, 2), (4, 4, 0)]
    assert _best_chain(points) == (4, [-1, -1, -1, -1, 1, 4])
