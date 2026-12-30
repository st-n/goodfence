"""Runtime blocks and type members at ambiguous TypeScript annotation boundaries."""

import pytest

from goodfence.langs._cfamily_expr import _js_annotation_operator
from goodfence.langs._cfamily_lex import lex_cfamily
from goodfence.model import LayerSite
from tests.test_layers_jsts import scan

_BODY = '{ const Y = "events"; require(Y); }'
_PATH = "app.ts"


def _runtime(source):
    sink = scan({_PATH: source})
    assert not sink.errors
    offset = source.index("require(Y)")
    site = LayerSite(_PATH, source.count("\n", 0, offset) + 1, offset, "js-load", "require")
    assert [ref.site for ref in sink.refs] == [site]
    assert sink.refs[0].raw_operand == r'["require","[[\"IDENT\",\"Y\"]]"]'
    assert [candidate.kind for candidate in sink.refs[0].candidates] == ["unresolved"]


@pytest.mark.parametrize("annotation", ["(void)", "({ a?: number })", "([a?: number])", "(T)", "(keyof T)"])
@pytest.mark.parametrize("tail", [
    _BODY + "\n[f()];", *(op + "\n" + _BODY for op in ("void is", "new is", "await is", "keyof")),
], ids=["index", "void", "new", "await", "keyof"])
def test_arrow(annotation, tail):
    _runtime(f"const load = (): {annotation} => {tail}")


@pytest.mark.parametrize("annotation", [
    r"(\u0076oid)", "([a: T])", "([a?])", "([void])", "({ a: [x?: Y] })",
    "({ a: { x?: string } })", "(T)", "keyof T",
])
def test_arrow_stops_before_next_declaration(annotation):
    _runtime(f"const load = (): {annotation} => {_BODY}\n[f()]\nconst next = () => 0;")


@pytest.mark.parametrize("source", [
    "abstract class C { abstract m(): (x) => { require(y): void }; }",
    "interface I { m(): (x) => { require(y): void }; }",
    "type F = (x) => { require(y): void };",
    "declare function f(): (x) => { import(id: string): void };",
    "function f(): (x) => { require(y): void } { return g; }",
    "const f = (): (x) => { require(y): void } => g;",
    "const f = (): (x) => { require(y): void }[K] | { require(z): void } => g;",
    "type F = (x: Map<A, B>) => { import(a, { b }: T); require({ a }, [b]?); };",
    "interface I { require(this: T, public readonly x: U, ...rest: V[]): void; }",
    "class C { require(private x: Map<K, V>, protected override y?: U) {} }",
    "interface I { require(keyof, is, asserts, async, type, readonly, override): T; }",
    "interface I { require({x: [a,, {b: c = 2}], [f(k)]: {d}, ...rest}: T): void; }",
    "interface I { import({default: x, 'k': y, 0: z}, [a = 1, ...tail]: T); }",
    "const o = { require({a: b = f(1, 2)} = obj, [x,,y] = arr, z = a < b) {} };",
    "declare function f(asserts: unknown): asserts asserts is { require(x): void };",
    "declare function f(is: unknown): asserts is is { require(x): void };",
    "declare function f(v: unknown): v is { require(x): void };",
])
def test_type_members_and_methods(source):
    sink = scan({_PATH: source})
    assert not sink.errors
    assert not sink.refs


@pytest.mark.parametrize("argument", [
    "void", "new", "return", "class", "function", "typeof", "delete", "true", "false", "null",
    r"\u0076oid", "{a?: T}", "[a?: T]", "[a: T]", "[void]", "{x: [a?]}", "{x:}", "[a =]",
    "a = b < c, d > e", "x, this: T", "this", "...", "x:", "x =", "{...x, y}", "[...x, y]",
])
def test_invalid_bindings_do_not_hide_calls(argument):
    sink = scan({_PATH: f"type T = {{ require({argument}); }}"})
    assert [ref.site.form for ref in sink.refs] == ["js-load"]


def test_shadowed_loader_stays_uncertain():
    source = 'function f({require}: T) { require("events"); } require("events");'
    sink = scan({_PATH: source})
    assert [ref.site.offset for ref in sink.refs] == [source.index("require("), source.rindex("require(")]
    assert [ref.candidates[0].kind for ref in sink.refs] == ["unresolved", "external"]


@pytest.mark.parametrize("result", [
    "asserts asserts is is", "asserts asserts is T", "asserts is is T", "v is is",
    "asserts keyof", "typeof Object.is", "Foo.is", "typeof a.is.b", "keyof\nis",
])
def test_predicate_case(result):
    _runtime("type is = { a: number }; switch (1) { case function(): "
             + result + " {} && (1): " + _BODY + " }")


@pytest.mark.parametrize(("head", "operator"), [
    ("asserts asserts is", True), ("asserts is is", True), ("asserts asserts is is", False),
    ("asserts\nasserts is is", True), ("asserts asserts\nis is", False),
    ("asserts asserts is\nis", False), ("v\nis", False), ("v is", True), ("Foo.is", False),
])
def test_same_line_predicate_head(head, operator):
    tokens = lex_cfamily(f": {head} {{}}", typescript=True)
    assert _js_annotation_operator(tokens, len(tokens) - 3) is operator


@pytest.mark.parametrize("element", ["x", "x?: string"])
def test_deep_array_return_does_not_recurse_during_shadow_lookup(element):
    pattern = "[" * 1500 + element + "]" * 1500
    _runtime(f"const load = (): ({pattern}) => {_BODY}\n[f()];")


@pytest.mark.parametrize(("path", "source", "form"), [
    ("web/a.js", "import x from 'val-loader!../other/b';", "js-import"),
    ("web/a.test.js", "import x from 'val-loader!../other/b';", "js-import"),
    ("web/e.spec.ts", "import x from '!!val-loader!../other/b';", "js-import"),
    ("web/m.mjs", "export * from '-!raw-loader!../other/y';", "js-export"),
    ("web/d.ts", "export const f = () => import('raw-loader!../other/y');", "js-load"),
    ("web/s.js", "const z = require('style-loader!../other/z.css');", "js-load"),
    ("web/c.cjs", "module.require('babel-loader/lib!../other/z');", "js-load"),
    ("web/j.jsx", "import x from '!loader!../other/b';", "js-import"),
    ("web/t.tsx", "import('raw-loader!../other/y');", "js-load"),
])
def test_n4_webpack_inline_loader_specifiers_stay_unresolved(path, source, form):
    sink = scan({path: source, "other/b.ts": "export const b = 1;"}, sources=("web/**",))
    assert not sink.errors
    assert [(r.site.form, r.candidates[0].kind) for r in sink.refs] == [(form, "unresolved")]
