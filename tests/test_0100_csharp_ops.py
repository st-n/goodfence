"""Portable C# dependencies, including the contracts consumed by Wave 2B."""

from dataclasses import replace

import pytest

from goodfence.cache_fields import validate_fields
from goodfence.cache_ir import HEADER, MAX_METADATA, decode_record, encode_record
from goodfence.langs._csharp_ops import csharp_facts
from goodfence.model import BlobFacts, BlobOpFact, ErrorFact

KEY = b"c" * 32
ROOT = "#0#0"


def extract(src, *, invalid=False):
    facts = csharp_facts(src)
    assert isinstance(facts, BlobFacts)
    assert not (facts.functions or facts.graph_ops or facts.suppressions or facts.parse_skipped)
    assert bool(facts.errors) == invalid, facts.errors
    assert all(isinstance(error, ErrorFact) for error in facts.errors)
    round_trip(src, facts)
    return facts


def round_trip(src, facts):
    lines = src.count("\n") + 1
    for section, ops in (("decl", facts.declarations), ("layer", facts.layer_ops)):
        last = -1
        for op in ops:
            assert isinstance(op, BlobOpFact)
            validate_fields(op.tag, op.args, lines, len(src), section)
            assert last < op.args[1]
            last = op.args[1]
    record = encode_record(KEY, facts, expected_text=src)
    assert decode_record(record, KEY, expected_text=src) == facts


def rows(src):
    return [(op.tag, *op.args[2:]) for op in extract(src).layer_ops]


def test_declarations():
    src = r"""
namespace @outer.\u0042 {
    partial class @class<T> where T : class {
        public readonly record struct R(int I);
        record class Nested { enum E { Red } }
        internal interface I<TItem> {}
        public delegate System.Collections.Generic.List<T> Callback<T>(T value);
        void F() { var f = delegate(int a) { return a; }; }
    }
    namespace Inner {
        partial struct Data {}
        record Message(string Text);
    }
    partial class @class<T> {}
}
namespace Next { class \U00000043afé {} }
struct Root {}
"""
    facts = extract(src)
    assert [(op.tag, *op.args[2:]) for op in facts.declarations] == [
        ("cs-ns", "outer.B", 0),
        ("cs-type", "outer.B.class", 0),
        ("cs-type", "outer.B.class.R", 0),
        ("cs-type", "outer.B.class.Nested", 0),
        ("cs-type", "outer.B.class.Nested.E", 0),
        ("cs-type", "outer.B.class.I", 0),
        ("cs-type", "outer.B.class.Callback", 0),
        ("cs-ns", "outer.B.Inner", 0),
        ("cs-type", "outer.B.Inner.Data", 0),
        ("cs-type", "outer.B.Inner.Message", 0),
        ("cs-type", "outer.B.class", 0),
        ("cs-ns", "Next", 0),
        ("cs-type", "Next.Café", 0),
        ("cs-type", "Root", 0),
    ]
    assert [op.args[3] for op in facts.layer_ops] == ["System.Collections.Generic.List"]


def test_namespace_scope_offsets_and_lexical_dedup():
    src = """namespace A.B {
    using Example;
    namespace C { X.Y(); X.Y(); }
    X.Y();
}
namespace A.B { X.Y(); }
X.Y();"""
    parent = src.index("namespace C") + 1
    other = src.rindex("namespace") + 1
    assert rows(src) == [
        ("cs-import", "Example", None, "A.B#1#0", 0),
        ("cs-qualified", "X.Y", None, f"A.B.C#1.{parent}#0", 0),
        ("cs-qualified", "X.Y", None, "A.B#1#0", 0),
        ("cs-qualified", "X.Y", None, f"A.B#{other}#0", 0),
        ("cs-qualified", "X.Y", None, ROOT, 0),
    ]


def test_directives_and_source_spelling():
    src = r"""global using Foo.Bar;
global using static global::Foo.Generic<int>.Nested<X<Y<Z>>>;
global using @alias = global::Foo.\u0042ar<X>;
namespace Foo.@class;
using Foo.Bar;
using static Foo.Bar.X;
using A = Foo.Bar;
using B=global::Foo.Bar.X;
using @C = @one.\U00000054wo;
partial record @type(int Count);
"""
    context = f"Foo.class#{src.index('namespace') + 1}#0"
    assert rows(src) == [
        ("cs-import", "Foo.Bar", None, ROOT, 4),
        ("cs-static", "global::Foo.Generic<int>.Nested<X<Y<Z>>>", "Foo.Generic.Nested", ROOT, 12),
        ("cs-alias", r"@alias = global::Foo.\u0042ar<X>", "Foo.Bar", ROOT, 12),
        ("cs-import", "Foo.Bar", None, context, 0),
        ("cs-static", "Foo.Bar.X", None, context, 0),
        ("cs-alias", "A = Foo.Bar", "Foo.Bar", context, 0),
        ("cs-alias", "B=global::Foo.Bar.X", "Foo.Bar.X", context, 8),
        ("cs-alias", r"@C = @one.\U00000054wo", "one.Two", context, 0),
    ]
    assert extract(src).declarations[-1].args[2] == "Foo.class.type"


def test_resources_and_literal_decoys():
    src = r'''
// namespace No.One; using Nope.Here;
/* Foo.Bar(); using static Example.Type; */
[assembly: Test("using Ignore.This;")]
class C {
    string a = @"using Fake.Space; X.Y";
    string b = """using Fake.Space; X.Y""";
    void Run() {
        using (var x = A.New()) { B.Read(); }
        using var y = Open();
        using System.IO.Stream z = Z.Open();
        await using var w = W.Read();
        using (x) { }
    }
}
'''
    assert [row[:2] for row in rows(src)] == [
        ("cs-qualified", name) for name in ("A.New", "B.Read", "System.IO.Stream", "Z.Open", "W.Read")
    ]


def test_maximal_chains_and_inner_expressions():
    src = r'''
this.Editor.Foo(); base.Editor.Foo(); Get().Editor.Foo(); list[Inner.Index].Editor.Foo();
"x".Editor.Foo(); 'z'.Editor.Foo(); 1.Editor.Foo(); true.Editor.Foo(); null?.Editor.Foo();
(Get(Other.Call())).Editor.Foo(); Get()?.Editor.Foo<Argument.Type>.Run();
Game.Core<Box<A.B>>.Inner<C>.Run(D.E());
global::Foo.Bar.Call(); global::Foo.Bar.Call(); global::Single();
@Game . \u0043ore<int> . Inner<X> . Run();
'''
    assert rows(src) == [
        ("cs-qualified", name, None, ROOT, 0) for name in ("Inner.Index", "Other.Call", "Argument.Type")
    ] + [
        ("cs-qualified", "Game.Core<Box<A.B>>.Inner<C>.Run", "Game.Core.Inner.Run", ROOT, 0),
        ("cs-qualified", "A.B", None, ROOT, 0),
        ("cs-qualified", "D.E", None, ROOT, 0),
        ("cs-qualified", "global::Foo.Bar.Call", "Foo.Bar.Call", ROOT, 8),
        ("cs-qualified", "global::Foo.Bar.Call", "Foo.Bar.Call", ROOT, 8),
        ("cs-qualified", "global::Single", "Single", ROOT, 8),
    ]


def test_unicode_dedup_absolute_and_source_coordinates():
    src = r"""// π
    @G\u0061me . @Foo.Bar(); Game.Foo.Bar(); global::@Game.Foo.Bar();
    global::Game.Foo.Bar();
"""
    a, b, c = extract(src).layer_ops
    assert a.args == (2, src.index("@"), r"@G\u0061me . @Foo.Bar", "Game.Foo.Bar", ROOT, 0)
    assert b.args == (2, src.index("global"), "global::@Game.Foo.Bar", "Game.Foo.Bar", ROOT, 8)
    assert c.args == (3, src.rindex("global"), "global::Game.Foo.Bar", "Game.Foo.Bar", ROOT, 8)


def test_interpolations():
    src = '''
namespace N;
#if UNITY_EDITOR
class C {
    string F(object Local) => $"a {{Ignore.This}} {Local.Name} {A.B():Fake.Format} {$"{C.D()}"}";
    string b = $@"{E.F()}";
    string c = $$"""ignore {Not.Code} {{global::G.H()}}""";
}
#endif
'''
    ops = extract(src).layer_ops
    for op, name in zip(ops, ("Local.Name", "A.B", "C.D", "E.F", "global::G.H"), strict=True):
        at = src.index(name)
        canonical, flags = ("G.H", 137) if name.startswith("global") else (None, 129)
        assert op.args == (src.count("\n", 0, at) + 1, at, name, canonical, "N#2#0", flags)


def test_interpolation_captures_unconditional_parameter():
    src = """
class View {
    string Render(object Value) {
#if UNITY_EDITOR
        return $"{Value.Text}";
#else
        return "";
#endif
    }
}
"""
    assert rows(src) == [("cs-qualified", "Value.Text", None, f"#0#{src.index('Value') + 1}", 1)]


def test_guard_spoof_and_shadow():
    src = """namespace Game;
class C {
    void One(object Param) {
        Param.Run(); Param.Run(); Field.Run();
        { var Local = Get(); Local.Run(); Local.Run(); }
        Local.Run(); Conditional.Run(); global::Field.Run();
    }
    void Two() { Param.Run(); Field.Run(); }
    private readonly object Field;
#if UNITY_EDITOR
    object Conditional;
    void Three() { Conditional.Run(); }
#endif
}
class D { void F() { Field.Run(); } }
"""
    def context(needle):
        return f"Game#1#{src.index(needle) + 1 if needle else 0}"

    assert [(operand, ctx, flags) for _, operand, _, ctx, flags in rows(src)] == [
        ("Param.Run", context("Param"), 0),
        ("Field.Run", context("Field;"), 0),
        ("Local.Run", context("Local ="), 0),
        ("Local.Run", context(None), 0),
        ("Conditional.Run", context(None), 0),
        ("global::Field.Run", context(None), 8),
        ("Param.Run", context(None), 0),
        ("Conditional.Run", context(None), 129),
        ("Field.Run", context(None), 0),
    ]
    assert all(not row[-1] & 128 for row in rows(src + "#undef UNITY_EDITOR"))


def test_uncertain_bindings_do_not_hide_owners():
    src = """class C {
    object Property { get; set; }
    object Expression => Expression.Name;
    object Get() { return Maybe; }
    void Run() {
#if X
        var Temp = Make();
#endif
        Temp.Use(); Property.Use(); Maybe.Use();
        Do(Argument); Argument.Use();
        var result = value switch { Constant => Constant.Use(), _ => null };
    }
}"""
    assert all(row[-2] == ROOT for row in rows(src))


def test_generic_method_multiple_bindings_and_declaration_order():
    src = r"""
class C {
    void F<T>([Attr] ref T @Left, Map<T, int>[] Right) where T : class {
        @Left.Call(); Right.Call(); One.Call(); Two.Call();
        var A = Build(1, 2); A.Call();
        object B, C; B.Call(); C.Call();
        using var Resource = Open(); Resource.Call();
        { object Local; Local.Call(); }
        Local.Call();
    }
    static readonly object One, Two;
}
"""
    needles = ["@Left,", "Right)", "One,", "Two;", "A =", "B,", "C;", "Resource =", "Local;", None]
    assert [row[-2] for row in rows(src)] == [
        f"#0#{src.index(needle) + 1 if needle else 0}" for needle in needles
    ]


def test_expression_body_and_lambda_extents():
    src = r"""class C {
    object F(object \u0041) => A.Text;
    void M() {
        Call(B => B.Name, B.Name);
        Call((object C) => C.Name, C.Name);
        foreach (var Item in Items) { Item.Name(); }
        Item.Name();
        A.Text();
    }
}"""
    names = [r"\u0041", "B =>", None, "C)", None, "Item in", None, None]
    assert [row[-2] for row in rows(src)] == [f"#0#{src.index(name) + 1 if name else 0}" for name in names]


def test_nested_types_never_share_field_proof():
    src = """class Outer {
        class Child { void M() { Game.Run(); } }
        void M() { Game.Run(); }
        object Game;
    }"""
    assert [row[-2] for row in rows(src)] == [ROOT, f"#0#{src.index('Game;') + 1}"]


@pytest.mark.parametrize("condition", [
    "UNITY_EDITOR", "UNITY_EDITOR && FOO", "FOO && (UNITY_EDITOR)", "((UNITY_EDITOR))",
    "(A && (UNITY_EDITOR && B)) && C", "UNITY_EDITOR // || disabled",
])
def test_positive_guards(condition):
    src = f"#if {condition}\nnamespace N {{ using A.B; class C {{ void M() {{ E.F(); }} }} }}\n#endif"
    facts = extract(src)
    assert [op.args[-1] for op in facts.declarations + facts.layer_ops] == [129] * 4


@pytest.mark.parametrize("condition", [
    "UNITY_EDITOR || FOO", "!UNITY_EDITOR", "UNITY_EDITOR && !FOO", "UNITY_EDITOR == true",
    "UNITY_EDITOR != false", "UNITY_EDITOR & FOO", "UNITY_EDITOR && (A || B)", "UNITY_EDITOR_X",
    "NOT_UNITY_EDITOR", "FOO // UNITY_EDITOR", "defined(UNITY_EDITOR)", "UNITY_EDITOR &&",
    "(UNITY_EDITOR", "UNITY_EDITOR)", "UNITY_EDITOR ()", "A UNITY_EDITOR", "UNITY_EDITOR + A",
])
def test_unproven_guards(condition):
    assert rows(f"#if {condition}\nusing A.B;\n#endif") == [("cs-import", "A.B", None, ROOT, 1)]


@pytest.mark.parametrize("other", ["#else", "#elif FOO", "#elif UNITY_EDITOR\nusing Other;\n#else"])
def test_later_siblings_void_proof(other):
    src = f"#if UNITY_EDITOR\nusing First;\n{other}\nusing Second;\n#endif"
    ops = rows(src)
    assert ops[0][1] == "First" and ops[-1][1] == "Second"
    assert all(op[-1] == 1 for op in ops)


@pytest.mark.parametrize("directive", ["#define UNITY_EDITOR", " # undef UNITY_EDITOR // tail"])
@pytest.mark.parametrize("before", [False, True])
def test_file_wide_spoof(directive, before):
    guard = "#if UNITY_EDITOR\nusing UnityEditor;\n#endif\n"
    spoof = f"#if OTHER\n{directive}\n#endif\n"
    assert rows(spoof + guard if before else guard + spoof) == [("cs-import", "UnityEditor", None, ROOT, 1)]


def test_nested_groups_and_spoof_decoys():
    src = '''
#define UNITY_EDITOR_EXT
/* #undef UNITY_EDITOR */
var text = @"
#define UNITY_EDITOR
";
#if UNITY_EDITOR
#if FOO
A.B();
#else
C.D();
#endif
#endif
#if UNITY_EDITOR
#if UNITY_EDITOR
E.F();
#endif
#elif BAR
G.H();
#else
I.J();
#endif
A.B();
'''
    assert [(row[1], row[-1]) for row in rows(src)] == [
        ("A.B", 129), ("C.D", 129), ("E.F", 129), ("G.H", 1), ("I.J", 1), ("A.B", 0)
    ]


@pytest.mark.parametrize("src", [
    "using", "global using static ;", "using A =", "using ;", "using A = ;", "using Foo.",
    "using Foo.Bar", "using A = global::;", "using A = Foo<Bar;", "using Foo..Bar;", "using @;",
    r"using Bad.\u00zz;", r"using \U00110000.Name;", r"class \u0030Oops {}", "namespace Foo. {}",
    "class {}", "namespace ;", "#if UNITY_EDITOR\nusing A;", "#else\nusing A;", "#endif",
])
def test_integrity_errors(src):
    extract(src, invalid=True)


@pytest.mark.parametrize("target", ["(int X, int Y)", "int[]", "externAlias::Thing"])
def test_uncertain_targets(target):
    op, = rows(f"using A = {target};")
    assert op[0] == "cs-alias" and op[1] == f"A = {target}" and op[-1] == 2


def test_hard_limits():
    assert rows("using " + "é" * 4096 + ";")[0][1] == "é" * 4096
    extract("using " + "é" * 4097 + ";", invalid=True)
    src = "#if X\n" * 512 + "A.B();\n" + "#endif\n" * 512
    assert rows(src) == [("cs-qualified", "A.B", None, ROOT, 1)]
    overflow = extract("#if X\n" + src + "#endif\nusing ;", invalid=True)
    assert overflow.errors == (ErrorFact("cs-conditional-cap", 513),)
    assert not overflow.layer_ops


def test_metadata_admission():
    src = "namespace Game;\n" + "".join(f"Game.Rendering.Feature{i:04}.Run();\n" for i in range(3000))
    facts = extract(src)
    assert len(facts.layer_ops) == 3000
    for i, op in enumerate(facts.layer_ops):
        assert op.args[2:] == (f"Game.Rendering.Feature{i:04}.Run", None, "Game#1#0", 0)
    record = encode_record(KEY, facts, expected_text=src)
    assert HEADER.unpack_from(record)[4] <= MAX_METADATA == 262_144


def test_oversized_facts_are_complete_even_when_uncacheable():
    src = "namespace Game;\n" + "global::Game.Rendering.Feature.Run();\n" * 3000
    facts = csharp_facts(src)
    assert not facts.errors
    assert len(facts.layer_ops) == 3000
    assert facts.layer_ops[-1].args[1] == src.rindex("global")
    with pytest.raises(ValueError):
        encode_record(KEY, facts, expected_text=src)
    for start in range(0, 3000, 1500):
        round_trip(src, replace(facts, layer_ops=facts.layer_ops[start:start + 1500]))


def test_file_scoped_namespaces_in_sibling_arms():
    src = """#if UNITY_EDITOR
namespace Tool;
class ToolWindow { void Run() { Service.Call(); } }
#elif OTHER
namespace Alternate;
struct Test { void Run() { Service.Call(); } }
#else
namespace Player;
record App { void Run() { Service.Call(); } }
#endif
"""
    facts = extract(src)
    assert [op.args[2:] for op in facts.declarations] == [
        ("Tool", 1), ("Tool.ToolWindow", 1), ("Alternate", 1), ("Alternate.Test", 1),
        ("Player", 1), ("Player.App", 1),
    ]
    for op, ns in zip(facts.layer_ops, ("Tool", "Alternate", "Player"), strict=True):
        start = src.index(f"namespace {ns}") + 1
        assert op.args[2:] == ("Service.Call", None, f"{ns}#{start}#0", 1)


def test_guarded_directives_and_generic_argument_dependencies():
    src = """#if UNITY_EDITOR
global using A = global::Game.Map<One.Item, Other.Box<global::Two.Item[]>>.Node;
global using static Game.Set<Three.Item>;
#endif"""
    assert rows(src) == [
        ("cs-alias", "A = global::Game.Map<One.Item, Other.Box<global::Two.Item[]>>.Node",
         "Game.Map.Node", ROOT, 141),
        ("cs-qualified", "One.Item", None, ROOT, 129),
        ("cs-qualified", "Other.Box<global::Two.Item[]>", "Other.Box", ROOT, 129),
        ("cs-qualified", "global::Two.Item", "Two.Item", ROOT, 137),
        ("cs-static", "Game.Set<Three.Item>", "Game.Set", ROOT, 133),
        ("cs-qualified", "Three.Item", None, ROOT, 129),
    ]


def test_logical_breaks_and_physical_lines():
    src = "// #undef UNITY_EDITOR\u2028#if UNITY_EDITOR\x85@Foo.\u03b1();\u2029#endif\nEnd.Test();"
    a, b = extract(src).layer_ops
    assert a.args == (1, src.index("@"), "@Foo.α", "Foo.α", ROOT, 129)
    assert b.args == (2, src.index("End"), "End.Test", None, ROOT, 0)


def test_delegates_and_constraint_keywords():
    src = """
class C<T> where T : class {
    delegate ref readonly T ByRef(T x);
    delegate (T, T) Pair(T x);
    delegate void Generic<U>(U x) where U : struct;
    unsafe delegate*<int, void> pointer;
}
"""
    assert [op.args[2] for op in extract(src).declarations] == ["C", "C.ByRef", "C.Pair", "C.Generic"]


def test_same_head_in_type_and_value_positions():
    src = """class C {
    Game.Value Field;
    void M() {
        Game.Call();
        var x = new Game.Value();
        var y = typeof(Game.Type);
        var z = Set<Game.Element>.Create();
    }
    object Game;
}"""
    assert [(row[1], row[3]) for row in rows(src)] == [
        ("Game.Value", ROOT), ("Game.Call", f"#0#{src.index('Game;') + 1}"),
        ("Game.Type", ROOT), ("Set<Game.Element>.Create", ROOT), ("Game.Element", ROOT),
    ]


# Exercise the same syntax at the fact and Unity policy boundaries.
BINDINGS = ("field", "parameter", "local")


def bound_source(binding, code, *, member=False):
    # Use a primary constructor or an accessor local to keep the indexer at class level.
    if "this[int i] {" in code:
        if binding == "parameter":
            return f"class C(object EditorApi) {{ {code} }}"
        if binding == "local":
            accessor = "get {" if "get {" in code else "set {"
            return "class C { " + code.replace(accessor, accessor + " object EditorApi;", 1) + " }"
        member = True
    if code.startswith("object F() =>"):
        if binding == "parameter":
            return "class C { " + code.replace("F()", "F(object EditorApi)", 1) + " }"
        member = True
    # Also probe member-only syntax in a local scope to exercise the lexical scanner.
    if member and binding == "field":
        return f"class C {{ object EditorApi; {code} }}"
    field = "object EditorApi;" if binding == "field" else ""
    parameter = "object EditorApi" if binding == "parameter" else ""
    local = "object EditorApi;" if binding == "local" else ""
    return f"class C {{ {field} void Run({parameter}) {{ {local} {code} }} }}"


QUERY_WORDS = "from select where orderby group by into join on equals let ascending descending".split()
SIGNATURES = [
    "delegate void D<T>", "abstract void F<T>", "abstract List<int> F", "abstract List<T[]> F<U>",
    "abstract T? F", "abstract T[,] F", "unsafe class D<T>", "static extern int* F",
    "static extern Native.S** F", "(int, int) F",
]
PATTERNS = [
    "Geo.Pair(EditorApi.Tool, _)", "Pair<int>(EditorApi.Tool, _)", "{ P: Geo.Pair(EditorApi.Tool, _) }",
    "[.. EditorApi.Tool]", "[{ P: [.. EditorApi.Tool] }]", "Geo.Pair<int>([.. EditorApi.Tool], _)",
    "not (A or Geo.Pair(EditorApi.Tool, _))",
]
TYPE_MEMBERS = [
    "EditorApi.Tool? Find() { return null; }",
    "private EditorApi.Tool? Find() { return null; } C(int x) : base() { }",
    "EditorApi.Tool? Find() { return null; } C(int x) : base() { }",
    "EditorApi.Tool? P { get; set; } C(int x) : this() { }",
    "EditorApi.Tool? Find() { return null; } class D : Foo { }",
    "EditorApi.Tool? Find() { return null; } void H<T>() where T : Foo { }",
    "(EditorApi.Tool, int)? Find() { return null; } C(int x) : base() { }",
    "unsafe int this[int i] { get { EditorApi.S* p = null; return 1; } }",
    "unsafe int this[int i] { set { EditorApi.S* p = null; } }",
    *(f"object F() => {op}(EditorApi.Tool).Bar(x);" for op in ("typeof", "default", "sizeof")),
    *(f"object F() => (EditorApi.Group){word};" for word in QUERY_WORDS),
    *(f"{signature}(EditorApi.Group {word});" for signature in [*SIGNATURES, "record D<T>"] for word in QUERY_WORDS),
    *(f"{signature}(EditorApi.S* p);" for signature in SIGNATURES),
    *(f"{ty} EditorApi.ITool.{member} => null;" for ty in ("List<int>", "int*", "int**", "(int, int)")
      for member in ("P", "this[int i]")),
    *(f"object F() => x is {pattern};" for pattern in PATTERNS),
    *(f"object F() => v switch {{ 1 => 0, {pattern} when ok => 1 }};" for pattern in PATTERNS),
    *(f"void F() {{ switch (v) {{ case {pattern}: break; }} }}" for pattern in PATTERNS),
    *(f"object F() => (EditorApi.Tool){operand};" for operand in (
        "with", "other", "await Get()", "nameof(value)", "when", "!(flag)", "!!(flag)",
    )),
    "object F() => Foo((from x in xs select x), (EditorApi.Tool)group);",
    "void F() { var q = from x in xs select x; var t = (EditorApi.Tool)select; }",
    "object F() => v switch { { P: [.. EditorApi.Tool] } => 1 };",
    "void F() { switch (v) { case [.. EditorApi.Tool] when ok: break; } }",
    "void F() { using (EditorApi.Tool x = Open()) {} }",
    "object F() => new EditorApi.Tool[3];", "object F() => stackalloc EditorApi.S[3];",
    "object F() => (EditorApi.Tool, int)[]? () => null;",
    "object F() => Foo<(int, EditorApi.Tool)[]>();", "object F() => Foo<Wrapper<EditorApi.Tool?>[]>();",
    "static extern EditorApi.S* F(EditorApi.Tool* p);", "static extern int* F(ref EditorApi.S* p);",
    "unsafe void ITool.F(EditorApi.S* p) {}",
    "[EditorApi.Attr] [A] void F() {}", "[EditorApi.Attr()] [A] void F() {}",
    "void F() { var f = [EditorApi.Attr] [A] () => null; }",
    "object F() => x switch { _ => EditorApi.Tool () => null };",
    "object F() => x switch { _ when (EditorApi.Tool)o == null => 1 };",
    "object F() => Foo(out Map<int, EditorApi.Tool> x);",
    "object F() => x is not (A or Geo.Pair(EditorApi.Tool, _)) && ok;",
    "void F() { try {} catch (EditorApi.ToolException) {} }",
    "void F() { (EditorApi.Tool, int) t = default; }",
    "void F() { (EditorApi.Tool, int) pair; }",
    "(EditorApi.Tool, int) F() => default;",
    "object F(object x) => ((EditorApi.Tool, int))x;",
    "void F() { (int, (bool, EditorApi.Tool))[] pairs; }",
    "object F(object x) => ((int, EditorApi.Tool)?)x;",
    "unsafe void F() { EditorApi.S* q = null; }",
    "unsafe EditorApi.S**[] F() => null;",
    "unsafe void F(void* p) { var q = (EditorApi.S*)p; }",
    "bool F(object v) => v is not EditorApi.Tool;",
    "bool F(object v) => v is int or EditorApi.Tool;",
    "bool F(object v) => v is object and EditorApi.Tool;",
    "int F(object v) => v switch { EditorApi.Tool => 1, _ => 0 };",
    "int F(object v) => v switch { null => 0, EditorApi.Tool => 1, _ => 2 };",
    "void F(object v) { switch (v) { case EditorApi.Tool: break; } }",
    "object F(object x) { return (EditorApi.Tool)x; }",
    "async Task F(object x) { await (EditorApi.Tool)x; }",
    "object F(bool x) => (EditorApi.Tool)!x;",
    "unsafe void F(EditorApi.S** p) {}",
    "unsafe void F(void* p) { var q = (EditorApi.S**)p; }",
    "object F(object x) => (EditorApi.Tool)x;",
    "object F(object x) => (EditorApi.Tool[])(x);",
    "object F(object x) => x as EditorApi.Tool;",
    "bool F(object x) => x is EditorApi.Tool;",
    "object F() => new EditorApi.Tool();",
    "object F() => typeof(EditorApi.Tool);",
    "object F() => default(EditorApi.Tool);",
    "int F() => sizeof(EditorApi.Tool);",
    "List<EditorApi.Tool> tools;",
    "EditorApi.Tool field;",
    "EditorApi.Tool? Property { get; set; }",
    "EditorApi.Tool[] F() => null;",
    "void F(EditorApi.Tool arg) {}",
    "class Child : EditorApi.Tool {}",
    "record Child<T>(T arg) : Base(arg), EditorApi.Tool;",
    "void F<T>() where T : class, EditorApi.Tool {}",
    "[EditorApi.Attr] void F() {}",
    "[Other, EditorApi.Attr()] void F() {}",
    "[return: EditorApi.Attr] object F() => null;",
    "[assembly: EditorApi.Attr] void F() {}",
    "void F((EditorApi.Tool, int) pair) {}",
    "void F() { Use(out (EditorApi.Tool, int) pair); }",
    "void F() { foreach ((EditorApi.Tool, int) pair in items) {} }",
    "void F() { fixed (EditorApi.S* p = data) {} }",
    "void F() { for (EditorApi.S* p = start; p != end; p++) {} }",
    "void F() { void G(EditorApi.S* p) {} }",
    "void F() { Use(out EditorApi.S* p); }",
    "void F() { EditorApi.S** p = null; }",
    "void F() { EditorApi.S*[] p; }",
    "unsafe EditorApi.S* F() => null;",
    "void F() { throw (EditorApi.ToolException)e; }",
    "void F() { yield return (EditorApi.Tool)x; }",
    "bool F() => !(EditorApi.Tool)x;",
    "bool F() => (EditorApi.Tool)!!flag;",
    "object F() => from x in xs select (EditorApi.Tool)x;",
    "object F() => from x in xs where (EditorApi.Tool)x != null select x;",
    "void F() { switch (v) { case object o when (EditorApi.Tool)o != null: break; } }",
    "bool F() => n > (EditorApi.Level)x;",
    "int F(object v) => v switch { EditorApi.Tool { } => 1 };",
    "void F() { switch (v) { case EditorApi.Tool { }: break; } }",
    "bool F(object v) => v is not (EditorApi.Tool);",
    "object F() => new (EditorApi.Tool, int)[n];",
    "object F() => typeof((EditorApi.Tool, int));",
    "object F() => default((EditorApi.Tool, int));",
    "object F() => x as (EditorApi.Tool, int)?;",
    "void F() { switch (v) { case 1: EditorApi.S* p = null; break; } }",
    "static extern void Native(EditorApi.S* p);",
    "abstract void G(EditorApi.S* p);",
    "delegate void D(EditorApi.S* p);",
    "C(EditorApi.S* p) : base() {}",
    "EditorApi.Tool this[int i] => null;",
    "[Obsolete] (EditorApi.Tool, int) G() => default;",
    "required (EditorApi.Tool, int) P { get; init; }",
    "void F() { var f = EditorApi.Tool () => null; }",
    "void F() { var f = (EditorApi.Tool, int) () => default; }",
    "void F() { var f = (EditorApi.S* p) => p; }",
    "void F() { var t = ((EditorApi.Tool, int), int) () => default; }",
    "object F() => from x in xs orderby (EditorApi.Tool)x select x;",
    "object F() => from x in xs group (EditorApi.Tool)x by x;",
    "object F() => v is (EditorApi.Tool or int);",
    "object F() => v switch { (EditorApi.Tool, _) => 0 };",
    "object F() => nameof(EditorApi.Tool);",
    "void F() { unknown EditorApi.Tool; }",
    "[assembly: EditorApi.Attr()] void F() {}",
    "object F() => new (EditorApi.Tool, int)();",
    "object F() => new (EditorApi.Tool, int)?[3];",
    "object F() => new Wrapper((EditorApi.Tool)x);",
    "void F() { var f = EditorApi.S* () => null; }",
    "void F() { var f = EditorApi.Tool? () => null; }",
    "void F() { var f = [EditorApi.Attr] () => null; }",
    "int this[EditorApi.S* p] => 0;",
    "int F(object v) => v switch { EditorApi.Tool(1) when flag => 1 };",
    "void F() { EditorApi.Tool item; }",
    "void F() { var x = (EditorApi.Tool)value; }",
    "void F() { EditorApi.S* p = &s; }",
    "async Task F() { await (EditorApi.Task)t; }",
    "void F() { var x = (EditorApi.Tool)(value); }",
    "void F() { var x = (EditorApi.Tool)!flag; }",
    "void F() { var x = (EditorApi.Tool)!!flag; }",
    "void F() { var x = (EditorApi.Tool)~bits; }",
    "object F() => from x in xs join y in ys on x equals (EditorApi.Tool)y select x;",
    "object F() => x is (EditorApi.Tool, int);",
    "object F() => x is not ((EditorApi.Tool, int), string);",
    "void F() { var x = new Container<EditorApi.Tool>(); }",
    *(f"public void operator {op}(int x) {{ }} int* EditorApi.ITool.this[int i] {{ get {{ return null; }} }}" for op in ("+=", "-=")),
]
RECEIVER_CALLS = [
    "typeof(Foo).GetMethod(EditorApi.Name)", "typeof(Foo).GetField(EditorApi.Name).GetValue(null)",
    "typeof(Foo).IsAssignableFrom(EditorApi.Val)", "typeof(int).Foo(EditorApi.Val)",
    "default(Foo).Bar(EditorApi.Val)", "sizeof(int).CompareTo(EditorApi.Val)",
]
VALUE_EXPRESSIONS = [
    *RECEIVER_CALLS,
    "x => x ? EditorApi.Val : 0", "Foo(c ? EditorApi.Val : 0)", "arr[c ? 0 : EditorApi.Idx]",
    "new[] { c ? EditorApi.A : EditorApi.B }", "new List<int> { EditorApi.Flag ? a : b }",
    "new int[,] { { EditorApi.A, EditorApi.B } }", "new int[][] { EditorApi.Items }",
    "new int[][] { new int[] { c ? EditorApi.Val : 0 } }",
    "new[] { 1 }.Any() ? EditorApi.A : EditorApi.B",
    "(float)EditorApi.Val / 2", "(T)EditorApi.Val", "(List<int>)EditorApi.Val", "(int[])EditorApi.Val",
    "((T, int))EditorApi.Val", "(T*)EditorApi.Val", "(T)(U)EditorApi.Val",
    "((IDisposable)EditorApi.Val).Dispose()", "Foo((int)EditorApi.Val)", "c ? (int)EditorApi.Val : 0",
    "new Foo((int)EditorApi.Val)", "Foo(ref EditorApi.Val)", "d.TryGetValue(k, out EditorApi.Val)",
    "Foo(in EditorApi.Val)", "Foo(value: ref EditorApi.Val)", "new Foo(in EditorApi.Val)",
    "from i in items orderby i, EditorApi.Key select i",
    "from i in items orderby i ascending, EditorApi.Key descending select i",
    *(f"from x in xs join y in ys on {key} select x" for key in ("EditorApi.Key equals y", "x equals EditorApi.Key")),
    "from x in xs group x by x into g select EditorApi.Val",
    "from x in xs where x is T select EditorApi.Val", "from x in xs select (int)EditorApi.Val",
    "x is Geo.Pair(int, _) && EditorApi.Flag", "x is [..] || EditorApi.Flag",
    "x is T ? EditorApi.Val : 0", "v switch { _ when (EditorApi.Flag) => 1, _ => 0 }",
    'new Dictionary<string, int> { { "k", EditorApi.Val } }',
    "EditorApi.Items?[0]", "a?[EditorApi.Idx]", "Foo(EditorApi.Val)?[0]",
    "c ? EditorApi.Items?[0] : 0", "c ? a?[EditorApi.Idx] : 0",
    "EditorApi.Val!.Foo()", "EditorApi.Val!?.Foo()", "EditorApi.Items![0]", "EditorApi.Run!()",
    "Foo!(EditorApi.Val)", "array![EditorApi.Idx]", "new int[EditorApi.Count] { 1, 2 }",
    "new int[1, EditorApi.Count]", "stackalloc int[EditorApi.Count]", '"abc"[EditorApi.Idx]',
    "c ? EditorApi.Get<int?>() : 0", "c ? EditorApi.Get<List<int?>>() : 0",
    *(f"Foo(a < EditorApi.Max, b > {rhs})" for rhs in ("3", '"3"', "'3'", "c", "-1", "null", "true")),
    *(f"Foo(a < b, EditorApi.Val > {rhs})" for rhs in ("3", "'3'", "c")),
    *(f"Foo(a < EditorApi.Max {op} b, c > d)" for op in ("+", "==", "%")),
    "Foo(a < EditorApi.Max ? b : c, d > e)", "a[i < EditorApi.Max] > b",
    "Foo(a < EditorApi.Max, b > 3) && ok", "Get<Dictionary<int[], (int, T)>>(EditorApi.Val)",
    *(f"{name}(EditorApi.Val)" for name in QUERY_WORDS),
    "Foo(a < EditorApi.Max, b >> c)", "Foo(a < EditorApi.Max, b >= c)",
    "x is object & EditorApi.Flag", "x is int == EditorApi.Flag",
    "x switch { _ when Foo() && EditorApi.Run() => 1, _ => 0 }",
    "x switch { _ when (bool)EditorApi.Flag => 1, _ => 0 }",
    "new (int, int)[EditorApi.Count]", "new int?[EditorApi.Count]", "new Foo<int>() { EditorApi.Val }",
    "Foo(EditorApi.Val)![0]", "from i in xs orderby i, Foo(EditorApi.Key) select i",
    "GetFn(EditorApi.Value)(1)",
    "from x in Pick(EditorApi.Value) select x",
    "from x in items orderby Key(EditorApi.Value) descending select x",
    "Foo(EditorApi.Value, 1)",
    "(EditorApi.Val)! + 1",
    "(EditorApi.Val) + 1",
    "GetFn()(EditorApi.Value)(1)",
    "fns[0](EditorApi.Value)(1)",
    "GetFn<int>(EditorApi.Value)(1)",
    "from x in Pick(EditorApi.Value, 1) select x",
    "Use((EditorApi.Value, 1))",
    "v switch { int => EditorApi.Value, _ => 0 }",
    "v switch { _ when EditorApi.Value => 1, _ => 0 }",
    "EditorApi.Value * count",
    "await EditorApi.Value * count",
    "Foo(EditorApi.Value * count)",
    "(EditorApi.Value)! is int",
    "Foo((EditorApi.Value, 1))(1)",
    "from x in (EditorApi.Value, 1) select x",
    "EditorApi.Run()", "EditorApi.Val?.ToString()", "EditorApi.Val->Field", "EditorApi.Arr[0]",
    "a + EditorApi.Val", "EditorApi.Val + 1", "EditorApi.Val * 2", "a * EditorApi.Val",
    "!EditorApi.Flag", "-EditorApi.Val", "~EditorApi.Bits", "EditorApi.Val ?? fallback",
    "EditorApi.Flag ? a : b", "cond ? EditorApi.Val : b", "cond ? a : EditorApi.Val",
    "EditorApi.Val is int", "EditorApi.Val as Foo", "EditorApi.Val switch { _ => 0 }",
    "EditorApi.Val with { A = 1 }", "(EditorApi.Val, 1) with { Item1 = 2 }",
    "x => EditorApi.Val", "from x in EditorApi.Items select x", "from x in xs select EditorApi.Val",
    "from x in xs where EditorApi.Flag select x", "from x in xs orderby EditorApi.Key descending select x",
    "from x in xs let y = EditorApi.Val select y", "Foo(EditorApi.Val)", "Foo(a, EditorApi.Val)",
    "Foo(name: EditorApi.Val)", "Foo<int>(EditorApi.Val)", "GetFn(a)(EditorApi.Val)",
    "arr[0](EditorApi.Val)", "Call(EditorApi.Val * 2)", "arr[EditorApi.Idx]", "[EditorApi.Val]",
    "new[] { EditorApi.Val * n }", "new S { A = EditorApi.Val }", "(EditorApi.Val)",
    "(EditorApi.Val)!! + 1", "(EditorApi.Val) * x", "(EditorApi.Val).ToString()",
    "(EditorApi.Val) as Foo", "(EditorApi.Val) is int", "((EditorApi.Val))", "Use((EditorApi.Val, 1))",
    "EditorApi.Value ? Get() : null", "(EditorApi.Value)!", "items[EditorApi.Value]",
    "Use(EditorApi.Value)", "(EditorApi.Value) is string", "EditorApi.Value[0]",
    "new Widget(EditorApi.Val)", "new List<int> { 1, EditorApi.Val * n }",
    "new int[] { EditorApi.Val * n }", "new List<int>() { EditorApi.Val }",
    "new S(EditorApi.Val) { A = 1 }", "new int[EditorApi.Val]", "new(EditorApi.Val)",
    "new S[] { new S { A = EditorApi.Val } }", "ifTrue ? (EditorApi.Val) : 0",
    "v switch { _ when EditorApi.Run() => 1, _ => 0 }",
    "Foo(EditorApi.Val, 1)", "await EditorApi.Val",
    "from x in xs group EditorApi.Val by x", "from x in xs group x by EditorApi.Val",
    "Foo<Bar<int>>(EditorApi.Val)", "obj.select(EditorApi.Val)", "new[] { (1, (EditorApi.Val, b)) }",
    "y is { A: 1 } ? EditorApi.Val : 0", "y is Foo { A: 1 } w ? EditorApi.Val : 0",
    "y is { A: 1 } w ? w * EditorApi.Val : 0",
    "y switch { 1 => true, _ => false } ? EditorApi.Val : 0",
    "c ? () => { return 1; } : d ? EditorApi.Val : EditorApi.A",
]
VALUE_STATEMENTS = [
    *(f"{call};" for call in RECEIVER_CALLS),
    "int this[int i] { get { int a = 1; Foo(EditorApi.Val); return a; } }",
    "int this[int i] { get { if (i < 0) throw x; EditorApi.Items.Add(i); return 1; } }",
    "int this[int i] { set { x = 1; EditorApi.Val = value; } }",
    "EditorApi.Items?[0].Run();", "return c ? a : EditorApi.Val;",
    "var x = c ? new int[] { 1 } : EditorApi.Items;", "var y = EditorApi.Flag ? a : b;",
    "for (; i * EditorApi.Val < 3; i++) {}", "using (var a = EditorApi.Open()) {}",
    "return (int)EditorApi.Val;", "return ref EditorApi.Val;", "ref var q = ref EditorApi.Val;",
    "using (EditorApi.Open()) {}", "await using (EditorApi.Open()) {}",
    "try {} catch (Exception e) when (EditorApi.Flag) {}", "try {} catch when (EditorApi.Flag) {}",
    "switch (x) { case 1: Foo(EditorApi.Val); break; }", "switch (x) { default: Foo(EditorApi.Val); break; }",
    "switch (x) { case Geo.Pair(int, _) when EditorApi.Flag: break; }",
    *(f"{prefix} Foo(EditorApi.Val);" for prefix in (
        "label:", "if (ok)", "while (ok)", "if (ok) {} else", "for (;;)", "foreach (var x in xs)",
        "using (s)", "lock (s)",
    )),
    "do Foo(EditorApi.Val); while (x);",
    "int[,] xs = { { EditorApi.A, 1 } };", "int[,,] xs = { { { 1, EditorApi.A } } };",
    "EditorApi.Val!.Foo();", "EditorApi.Run!();", "EditorApi.Items![0] = 1;",
    "(EditorApi.A, EditorApi.B) = (1, 2);", "EditorApi.Val >>>= 1;",
    "if (i < EditorApi.Max) return a > b;", "if (i < EditorApi.Max) Foo(y > 2);",
    "EditorApi.Val = 1;", "EditorApi.Val += 1;", "EditorApi.Val++;", "EditorApi.Val--;",
    "EditorApi.Run();", "var x = EditorApi.Run();", "var z = EditorApi.A * b;",
    "x += EditorApi.Val;", "return EditorApi.Val * scale;", "yield return EditorApi.Val;",
    "throw EditorApi.Error;", "await EditorApi.Task;", "foreach (var x in EditorApi.Items) {}",
    "if (EditorApi.Flag) {}", "if (EditorApi.Val * n > 0) {}", "while (EditorApi.Val * n > 0) {}",
    "switch (EditorApi.Val * n) { default: break; }", "int[] a = { EditorApi.Val * n };",
    "for (int i = 0; EditorApi.Val * n > i; i++) {}", "var t = (EditorApi.Val, b);",
    "for (EditorApi.Val = 0; i < 2; i++) {}", "EditorApi.Val *= n;", "EditorApi.Val ??= x;",
    "++EditorApi.Val;", "--EditorApi.Val;", "EditorApi.Val <<= n;", "EditorApi.Val >>= n;",
    "return (EditorApi.Val, 1);", "Foo(EditorApi.Val * n);", "(EditorApi.Val).ToString();",
]


@pytest.mark.parametrize("binding", BINDINGS)
@pytest.mark.parametrize("member", TYPE_MEMBERS)
def test_unshadowed_type_positions(binding, member):
    src = bound_source(binding, member, member=True)
    refs = [op for op in rows(src) if op[1].startswith("EditorApi.")]
    assert len(refs) == member.count("EditorApi.") > 0
    assert all(op[0] == "cs-qualified" and op[3] == ROOT for op in refs)


VALUE_CASES = [f"object F() => {expr};" for expr in VALUE_EXPRESSIONS] + VALUE_STATEMENTS
VALUE_CASES += [f"var x = (EditorApi.Val)! {op} y;" for op in "+ - * / % == != ?? && || < > & | ^".split()]


@pytest.mark.parametrize("binding", BINDINGS)
@pytest.mark.parametrize("code", VALUE_CASES)
def test_shadowed_value_expressions(binding, code):
    src = bound_source(binding, code)
    refs = [op for op in rows(src) if op[1].startswith("EditorApi.")]
    shadow = f"#0#{src.index('EditorApi') + 1}"
    assert len(refs) == code.count("EditorApi.") > 0
    assert all(op[0] == "cs-qualified" and op[3] == shadow for op in refs)


def test_nested_value_groups_inherit_evidence_iteratively():
    depth = 2000
    value = "(" * depth + "EditorApi.Val" + ", 1)" * depth
    cast = "(" * depth + "EditorApi.Tool" + ", int)" * depth
    src = bound_source("local", f"var v = {value}; var t = ({cast})x;")
    assert [row[3] for row in rows(src)] == [f"#0#{src.index('EditorApi') + 1}", ROOT]


@pytest.mark.parametrize("binding", BINDINGS)
def test_cast_and_member_access_with_same_head(binding):
    src = bound_source(binding, """
        Use(EditorApi.Tool);
        var item = (EditorApi.Tool)value;
        var x = (EditorApi.Value);
        var y = items[EditorApi.Index];
        EditorApi.Run();
        global::EditorApi.Value();
    """)
    shadow = f"#0#{src.index('EditorApi') + 1}"
    assert [(op[1], op[3]) for op in rows(src)] == [
        ("EditorApi.Tool", shadow), ("EditorApi.Tool", ROOT), ("EditorApi.Value", shadow),
        ("EditorApi.Index", shadow), ("EditorApi.Run", shadow), ("global::EditorApi.Value", ROOT),
    ]
