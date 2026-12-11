from __future__ import annotations

import json

import pytest

from goodfence.langs._cfamily_lex import lex_cfamily
from goodfence.langs._cfamily_literals import js_identifier
from goodfence.langs.jsts import JSTS_EXTS, scan_jsts
from tests._kit import git_commit_all, git_init_and_commit, git_run, run_check_json
from tests.test_layers_authority import configure, put, seed
from tests.test_layers_manifests import Sink, index_for, rule


def scan(files, sources=("**",), extra=()):
    sink = Sink()
    index = index_for(files, rule("jsts", sources), extra=extra)
    assert not index.input_errors
    code = {path: src for path, src in files.items() if any(path.endswith(ext) for ext in JSTS_EXTS)}
    scan_jsts(code, layer_sink=sink, manifest_index=index)
    return sink


def test_jsts_import_forms_test_files_offsets_and_legacy_parity():
    path = "app/example.test.ts"
    src = '''import value from "./value"; import type { Thing } from "./types";
import type from "./actually-value";
import { type Other } from "./types";
export type { Thing } from "./types";
export * from "./facade";
require("./value"); module.require("./facade"); import("./value"); import(prefix + name);
'''
    files = {path: src, "app/value.ts": "", "app/types.ts": "", "app/actually-value.ts": "", "app/facade.ts": ""}
    sink = scan(files, (path,))
    assert ("jsts", path) in sink.sources
    refs = sink.refs
    assert [r.site.form for r in refs] == ["js-import"] * 4 + ["js-export"] * 2 + ["js-load"] * 4
    assert [(r.site.provenance) for r in refs[:6]] == ["value", "type-only", "value", "type-only", "type-only", "value"]
    assert (refs[0].site.line, refs[1].site.line) == (1, 1)
    assert refs[0].site.offset == 0
    assert refs[1].site.offset == src.index("import type")
    assert refs[7].site.offset == src.index("module.require")
    assert json.loads(refs[8].raw_operand) == ["import", "./value"]
    loader, computed = json.loads(refs[9].raw_operand)
    assert loader == "import"
    assert json.loads(computed) == [["IDENT", "prefix"], ["OP", "+"], ["IDENT", "name"]]
    assert refs[9].candidates[0].kind == "unresolved"

    active = Sink()
    files["app/example.ts"] = files.pop(path)
    assert scan_jsts(files) == scan_jsts(files, layer_sink=active)


def test_jsts_workspace_alias_into_excluded_tree_and_changing_only_metadata():
    files = {
        "package.json": '{"workspaces":["packages/*"]}',
        "packages/demo/package.json": '{"name":"@demo/helpers","exports":{"./*":{"types":"./src/*.ts","default":"./src/*.js"}}}',
        "app/tsconfig.json": '{"compilerOptions":{"paths":{"@private/*":["../local/*"]}}}',
        "app/run.ts": "\n" * 6 + 'import "@private/x"; import "@demo/helpers/widget"; import "@scope/out/sub";',
        "local/x.ts": "",
        "packages/demo/src/widget.ts": "",
        "packages/demo/src/widget.js": "",
    }
    args = (("app/run.ts",), ("vendor/private/x.ts",))
    first = scan(files, *args)
    files["app/tsconfig.json"] = files["app/tsconfig.json"].replace("../local", "../vendor/private")
    second = scan(files, *args)
    assert first.refs[0].candidates[0].target == "local/x.ts"
    assert (first.refs[0].site.line, first.refs[0].site.offset) == (7, 6)
    assert first.refs[0].site == second.refs[0].site
    assert second.refs[0].candidates[0].target == "vendor/private/x.ts"
    assert second.refs[0].candidates[0].owner_kind == "excluded_path"
    assert ("jsts", "excluded_path", "vendor/private/x.ts") in second.owners
    assert {c.target for c in second.refs[1].candidates} == {"packages/demo/src/widget.ts", "packages/demo/src/widget.js"}
    assert second.refs[2].candidates[0].target == "@scope/out"


def test_jsts_extension_collisions_alias_ranking_and_package_imports():
    files = {
        "package.json": '{"imports":{"#tool":{"default":"./tool.js","node":"node:fs"},"#blocked":null}}',
        "tsconfig.json": '{"compilerOptions":{"baseUrl":".","paths":{"x*":["./bad"],"x*y":["./good"],"xy":["./exact"]}}}',
        "app.ts": 'import "./tool.js"; import "./dir"; import "xy"; import "xxy"; import "#tool"; import "#blocked";',
        "tool.js": "", "tool.ts": "", "tool.tsx": "", "dir/index.cts": "",
        "exact.ts": "", "good.ts": "", "bad.ts": "",
    }
    refs = scan(files, ("app.ts",)).refs
    assert {c.target for c in refs[0].candidates} == {"tool.js", "tool.ts", "tool.tsx"}
    assert refs[1].candidates[0].target == "dir/index.cts"
    assert refs[2].candidates[0].target == "exact.ts"
    assert refs[3].candidates[0].target == "good.ts"
    assert {c.target for c in refs[4].candidates} == {"tool.js", "tool.ts", "tool.tsx", "fs"}
    assert refs[5].candidates[0].kind == "unresolved"


def test_jsts_template_regex_jsx_binding_and_literal_escapes():
    source = '''const matcher = /require("no")/;
const text = <p>import("no") { require("yes") }</p>;
other.require("no");
function nested(require) { require("maybe"); }
import(`fixed`); import(`computed/${ name }`); import(`computed/${ /* c */ name }`);
import("scope\\u002dname");
'''
    refs = scan({"app.tsx": source}).refs
    assert [ref.candidates[0].target for ref in refs] == ["yes", "", "fixed", "", "", "scope-name"]
    assert refs[3].raw_operand == refs[4].raw_operand


def test_jsts_redirect_candidate_and_operand_caps():
    files = {
        "package.json": '{"imports":{"#again":"#again"," #items":"unused","#many":' + json.dumps(["pkg"] * 257) + '}}',
        "app.ts": 'import "#again"; import "#many"; import "' + "a" * 8193 + '";',
    }
    sink = scan(files, ("app.ts",))
    assert not sink.refs
    assert [error.cause for error in sink.errors] == [
        "layer-redirect-cap", "layer-candidate-cap", "layer-operand-cap",
    ]


def test_jsts_loader_bindings_distinguish_type_names_and_destructuring():
    src = """function a(config: module) { module.require("real"); }
function b({require}) { require("maybe"); }
function c({require: value}) { require("real"); }
function d() { const {require} = settings; require("maybe"); }
"""
    assert [ref.candidates[0].target for ref in scan({"entry.ts": src}).refs] == ["real", "", "real", ""]


@pytest.mark.parametrize(("source", "expected"), [
    ('class X extends require("events") {}', [(1, "external", "events")]),
    ('require("events")\n{ const n = 1; }', [(1, "external", "events")]),
    ('function f() { return\n{ require("events")\n{} } }', [(2, "external", "events")]),
    ('const E = require("events")\nclass X extends E {}', [(1, "external", "events")]),
    ('declare function require(id: string): unknown;\nrequire("events");', [(2, "unresolved", "")]),
    ('const f = function require() { return require("inside"); };\nrequire("events");',
     [(1, "unresolved", ""), (2, "external", "events")]),
    ('const f = function require(): T { return require("inside"); };\nrequire("events");',
     [(1, "unresolved", ""), (2, "external", "events")]),
    ('const f = function require(): { require(): T } { return other; };\nrequire("events");',
     [(2, "external", "events")]),
    ('function require() {}\nrequire("events");', [(2, "unresolved", "")]),
    ('interface Loader { require(id: string): unknown }\ntype L = { require(): void };\nrequire("events");',
     [(3, "external", "events")]),
    ('interface Loader { nested: { deeper: { require(id: string): unknown } } }', []),
    ('type Loader = { nested: { require(id: string): unknown } };', []),
    ('const obj = { require(id) { return require("events"); } };\nobj.require("ignore");',
     [(1, "external", "events")]),
    ('class X { require(id: string): unknown { return require("events"); } }',
     [(1, "external", "events")]),
    ('class X { x = 1\nrequire(id: string) { return require("events"); } }',
     [(2, "external", "events")]),
    ('class X { current = count++\nrequire(name) { return name; } }', []),
    ('class X { current = count--\nrequire(name) { return name; } }', []),
    ('class X { current = arr[0]++\nrequire(name) { return name; } }', []),
    ('class X { current = this.new++\nrequire(name) { return name; } }', []),
    ('class X { current = value!\nrequire(name) { return name; } }', []),
    ('class X { current = "s"!\nrequire(name) { return name; } }', []),
    ('class X { current = 42!\nrequire(name) { return name; } }', []),
    ('class X { current = /abc/g!\nrequire(name) { return name; } }', []),
    ('class X { current = a!!\nrequire(name) { return name; } }', []),
    ('class X { current = /abc/g\nrequire(name) { return name; } }', []),
    ('class X { current = get\nrequire(name) { return name; } }', []),
    ('class X { current = obj.static\nrequire(name) { return name; } }', []),
    ('class X { current = 1;\n* require(name) { yield name; } }', []),
    ('class X { current = 1\nasync * require(name) { yield name; } }', []),
    ('class X { x = enabled &&\nrequire("events")\n}', [(2, "external", "events")]),
    ('class X { x = ++\nrequire("events").count\n}', [(2, "external", "events")]),
    ('class X { x = !\nrequire("events")\n}', [(2, "external", "events")]),
    ('async function f() { return await !\nrequire("events"); }', [(2, "external", "events")]),
    ('function f() { count\n++\nrequire("events").count; }', [(3, "external", "events")]),
    ('class X { x = count++\n* require("events")\n}', [(2, "external", "events")]),
    ('class X { x = count++\n* require(mod)\n}', [(2, "unresolved", "")]),
    ('class X { x = /abc/g\n* require("events")\n}', [(2, "external", "events")]),
    ('class X { x = 1\n* require("events")\n}', [(2, "external", "events")]),
    ('class X { x = {} / 1 /\nrequire("events")\n}', [(2, "external", "events")]),
    ('class X { x = {} / 1 /\nrequire(mod)\n}', [(2, "unresolved", "")]),
    ('class X { x = function () {} / 1 /\nrequire("events")\n}', [(2, "external", "events")]),
    ('class X { x = class {} / 2 /\nrequire("events")\n}', [(2, "external", "events")]),
    ('class X { x = await / 2 /\nrequire("events")\n}', [(2, "external", "events")]),
    ('class X { x = a ! / 2 /\nrequire("events")\n}', [(2, "external", "events")]),
    ('class X { x = a ! / 2 /\nrequire(mod)\n}', [(2, "unresolved", "")]),
    ('class X { x = (foo as Pair<A, B>) +\nrequire(mod)\n}', [(2, "unresolved", "")]),
    ('class X { x = foo as Record<string, Array<number>> / 2 /\nrequire(mod)\n}', [(2, "unresolved", "")]),
    ('const o = { a: x = 1, require(id) { return id; } };', []),
    ('const o = { a: (foo as Pair<A, B>) +\nrequire(mod) };', [(2, "unresolved", "")]),
])
def test_jsts_require_declarations_and_executable_sites(source, expected):
    refs = scan({"entry.ts": source}).refs
    assert [(ref.site.line, ref.candidates[0].kind, ref.candidates[0].target) for ref in refs] == expected


@pytest.mark.parametrize(("source", "package", "finding"), [
    ('class X { x =\nrequire("events")\n}', "events", "goodfence-layer-forbidden"),
    ('require("../node_modules/react")', "react", "goodfence-layer-unresolved"),
])
def test_jsts_external_rule_checks_initializers_and_relative_node_modules(tmp_path, capsys, source, package, finding):
    repo = tmp_path / "repo"
    path = "app/entry.ts"
    git_init_and_commit(repo, {path: ""})
    boundary = rule("jsts", ("app/**",), externals=(package,))
    configure(repo, boundary)
    seed(repo, boundary)
    git_commit_all(repo, "protect external boundary")
    git_run(repo, "checkout", "-b", "candidate")
    put(repo, path, source)
    git_commit_all(repo, "add loader")
    rc, report = run_check_json(repo, "--ci", "--target", "main", capsys=capsys)
    assert rc == 1
    assert [(item["rule"], item["file"]) for item in report["findings"]] == [(finding, path)]


def test_jsts_dotted_stems_probe_extensions_and_index_and_preserve_exact_files():
    files = {
        "app/demo.ts": ('import "./helper.service"; import "../engine/private/session.v2"; '
                        'require("./user.model"); import "./theme.css";'),
        "app/helper.service.ts": "", "engine/private/session.v2.ts": "", "app/user.model/index.js": "",
        "app/theme.css": "", "app/theme.css.ts": "",
    }
    assert [[c.target for c in ref.candidates] for ref in scan(files, ("app/demo.ts",)).refs] == [
        ["app/helper.service.ts"], ["engine/private/session.v2.ts"], ["app/user.model/index.js"], ["app/theme.css"],
    ]


@pytest.mark.parametrize("paths", ['{"*":["types/*"]}', '{"react":["./shims/react"]}'])
def test_jsts_missing_alias_can_fall_back_but_local_path_misses_cannot(paths):
    files = {
        "mapped/tsconfig.json": '{"compilerOptions":{"paths":' + paths + '}}',
        "package.json": '{"workspaces":["packages/{utils,other}"]}',
        "packages/utils/package.json": '{"name":"@acme/utils","main":"dist/index.js","types":"src/index.ts"}',
        "packages/utils/src/index.ts": "",
        "mapped/main.ts": 'import "react";',
        "app/main.ts": 'import "@acme/utils"; require("./missing"); require("../../outside");',
    }
    refs = scan(files, ("app/main.ts", "mapped/main.ts")).refs
    assert [{c.owner_kind for c in ref.candidates} for ref in refs] == [
        {"path", "local_unknown_path"}, {"local_unknown_path"}, {"unresolved"}, {"unresolved"},
    ]
    del files["mapped/tsconfig.json"]
    assert scan(files, ("mapped/main.ts",)).refs[0].candidates[0].target == "react"
    files["packages/utils/package.json"] = '{"name":"@acme/utils","main":"../../outside.js"}'
    assert scan(files, ("app/main.ts",)).refs[0].candidates[0].owner_kind == "unresolved"


@pytest.mark.parametrize(("path", "source", "kind"), [
    ("entry.mjs", 'const ok = obj.default <a > b; import "events";', "external"),
    ("entry.cjs", 'const ok = obj?.default <a > b; require("events");', "external"),
    ("entry.mjs", 'const x = {} / 2; import "events"; // /', "external"),
    ("entry.mjs", 'const x = function() { return 10; } / 2; import "events"; // /', "external"),
    ("entry.mjs", 'const x = class {} / 2; export * from "events"; // /', "external"),
    ("entry.mts", 'let x: any = 10; const y = x ! / 2; import "events"; // /', "external"),
    ("entry.js", 'class C { x = {} / require("events") / 2 }', "external"),
    ("entry.js", 'class C { x = {} / require(id) / 2 }', "unresolved"),
    ("entry.js", 'class C { x = flag && {} / require("events") / 2 }', "external"),
    ("entry.js", 'const x = flag ? {} : {} / require("events") / 2;', "external"),
    ("entry.js", 'const x = async function() {} / require("events") / 2;', "external"),
    ("entry.js", 'const x = `${{} / require("events") / 2}`;', "external"),
    ("entry.js", 'if (flag) {} /require("fake")/.test(value); require("events");', "external"),
    ("entry.cjs", 'obj.class\nrequire("events");', "external"),
    ("entry.cjs", 'obj?.class\nmodule.require("events");', "external"),
    ("entry.cjs", 'obj.function *\nrequire("events");', "external"),
    ("entry.js", 'class X { x = class extends\nrequire(id) {} }', "unresolved"),
    ("entry.js", 'class X { static Base = class Impl extends\nrequire(id) {} }', "unresolved"),
    ("entry.js", 'const o = { Base: class extends\nrequire(id) {} };', "unresolved"),
    ("entry.js", 'const o = { impl: useNative ?\nrequire(id) : fallback };', "unresolved"),
    ("entry.js", 'const o = { impl: useNative ?\nrequire(id)\n: fallback };', "unresolved"),
    ("entry.js", 'configure({ impl: useNative ?\nrequire(id) : fallback });', "unresolved"),
    ("entry.js", 'const o = { impl: useNative ?\nrequire("events") : fallback };', "external"),
])
def test_jsts_expression_context_keeps_dependency_tokens(path, source, kind):
    sink = scan({path: source})
    assert not sink.errors
    [ref] = sink.refs
    assert (ref.candidates[0].kind, ref.candidates[0].target) == (kind, "events" if kind == "external" else "")


@pytest.mark.parametrize(("path", "source", "loader", "kind"), [
    ("entry.ts", 'require<number>("events");', "require", "external"),
    ("entry.ts", 'require<Map<K, V>>("events");', "require", "external"),
    ("entry.ts", 'module.require<T>("events");', "module.require", "external"),
    ("entry.ts", 'module?.require?.<T>("events");', "module.require", "external"),
    ("entry.ts", 'require?.<T>(id);', "require", "unresolved"),
    ("entry.ts", '(require)<T>("events");', "require", "external"),
    ("entry.cjs", 'require?.("events");', "require", "external"),
    ("entry.cjs", 'module?.require("events");', "module.require", "external"),
    ("entry.cjs", '(require)("events");', "require", "external"),
    ("entry.cjs", '((require))("events");', "require", "external"),
    ("entry.cjs", '(module.require)("events");', "module.require", "external"),
    ("entry.cjs", r'r\u0065quire("events");', "require", "external"),
    ("entry.cjs", r'mod\u{75}le.r\u0065quire("events");', "module.require", "external"),
    ("entry.cjs", r'function f(r\u0065quire) { require("events"); }', "require", "unresolved"),
])
def test_jsts_loader_callee_forms(path, source, loader, kind):
    [ref] = scan({path: source}).refs
    assert json.loads(ref.raw_operand)[0] == loader
    assert (ref.candidates[0].kind, ref.candidates[0].target) == (kind, "events" if kind == "external" else "")


def test_jsts_unicode_property_names_and_non_loader_arguments():
    # ECMAScript permits escapes in property names, including the keyword import.
    source = r'const o = { im\u0070ort(id) { return id; } }; o.im\u0070ort("other"); f(require)("other");'
    assert not scan({"entry.cjs": source}).refs
    names = [tok.raw for tok in lex_cfamily(source, js_regex_literals=True) if tok.raw.startswith(r"im\u")]
    assert [js_identifier(name) for name in names] == ["import", "import"]


@pytest.mark.parametrize(("path", "source"), [
    ("entry.mjs", 'export default { require(id) { return id; } };'),
    ("entry.js", 'const o = { inner: { require(id) { return id; } } };'),
    ("entry.js", 'const o = flag ? { require(id) { return id; } } : { require(id) {} };'),
    ("entry.ts", 'class Box<K, V = string> { require(id: K): V { throw id; } }'),
    ("entry.ts", 'interface I<A, B> { require(id: A): B; }'),
    ("entry.ts", 'interface I<A, B> extends Other<A>, Next<B> { require(id: A): B; }'),
    ("entry.ts", 'type T<A> = { require(id: A): void };'),
    ("entry.ts", 'class Box<T extends { a: number }> { require(id: T) {} }'),
    ("entry.ts", 'class Box { @dec require(id) {} @lib.dec() require(other) {} }'),
    ("entry.ts", 'class X { current = [] as Array<string>\nrequire(id) {} }'),
    ("entry.ts", 'class X { current = foo<string>\nrequire(id) {} }'),
    ("entry.tsx", 'class X { current = <div />\nrequire(id) {} }'),
    ("entry.js", 'class X { current = void /abc/\nrequire(id) {} }'),
    ("entry.js", 'class X { current = typeof /abc/\nrequire(id) {} }'),
    ("entry.js", 'class X { current = delete /abc/\nrequire(id) {} }'),
    ("entry.js", 'class X { current = key in /abc/\nrequire(id) {} }'),
    ("entry.js", 'class X { current = key instanceof /abc/\nrequire(id) {} }'),
    ("entry.js", 'class X { current = a > /abc/\nrequire(id) {} }'),
    ("entry.js", 'class X { first = a < b\ncurrent = a > /abc/\nrequire(id) {} }'),
])
def test_jsts_member_lists_and_field_terminators(path, source):
    sink = scan({path: source})
    assert not sink.errors and not sink.refs


@pytest.mark.parametrize("source", [
    'function f(require, defaultValue = `${require("events")}`) {}',
    'const o = { load(require) { return `${require("events")}`; } };',
    'class C { load(require, value = `${`${require("events")}`}`) { return value; } }',
    'const f = (require) => `${require("events")}`;',
])
def test_jsts_template_interpolation_inherits_commonjs_shadows(source):
    [ref] = scan({"entry.js": source}).refs
    assert ref.candidates[0].kind == "unresolved"


def test_jsts_nearest_package_self_reference_with_no_workspace():
    source = 'import { value } from "@demo/helper/local";'
    prefix = "packages/helper/"
    files = {
        "package.json": '{"name":"root"}',
        prefix + "package.json": '{"name":"@demo/helper","exports":{"./local":"./lib.js"}}',
        prefix + "lib.js": "export const value = 1;",
        prefix + "src/main.mjs": source,
        "sibling/main.mjs": source,
    }
    [local, external] = scan(files).refs
    assert local.candidates[0].target == prefix + "lib.js"
    assert external.candidates[0].kind == "external"


@pytest.mark.parametrize(("specifier", "target"), [
    ("../allowed/types", "allowed/types.d.ts"),
    ("../allowed/types.mjs", "allowed/types.d.mts"),
    ("../allowed/types", "allowed/types/index.d.cts"),
])
def test_jsts_type_import_resolves_declaration_extensions(specifier, target):
    source = f'import type {{ Foo }} from "{specifier}"; import "{specifier}";'
    [type_ref, value_ref] = scan({"app/main.ts": source, target: "export type Foo = string;"}).refs
    assert type_ref.site.provenance == "type-only"
    assert type_ref.candidates[0].target == target
    assert value_ref.candidates[0].owner_kind == "local_unknown_path"


@pytest.mark.parametrize(("path", "source", "kind"), [
    ("entry.cjs", 'const f = () => {}\n/["]/.test(s) && require("events")', "external"),
    ("entry.cjs", "const f = () => {\n  return 0;\n}\n/[']/.test(s) && require(mod)", "unresolved"),
    ("entry.cjs", 'if (a) !/["]/.test(s) && require("events")', "external"),
    ("entry.cts", 'if (a) !/["]/.test(s) && require("events")', "external"),
    ("entry.cts", 'function f(a: string): void\nfunction f(a: any) {}\n/["]/.test(s); require("events")', "external"),
    ("entry.cjs", 'class C { #default = 1; m(a, b) { return this.#default <a > b; } }\nrequire("events");', "external"),
    ("entry.cjs", 'class C { #default = 10; m() { return this.#default / 2; } } require("events"); // /', "external"),
    ("entry.cjs", 'class C { #if(x) { return x; } m() { return this.#if(10) / 2; } } require("events"); // /', "external"),
    ("entry.cjs", 'class C { #default = 1; m() { this.#default\n{ require(("events"))\n{} } } }', "unresolved"),
    ("entry.mjs", "const x = a < b > /'/.test('x'); import 'events'; // '", "external"),
    ("entry.mjs", 'const x = a < b > /require("ignored")/.test(s); import "events";', "external"),
    ("entry.mjs", 'const f = a < b && function() {} / 2; import "events"; // /', "external"),
    ("entry.cjs", 'class X { static ok = LO < a && b >\nrequire(mod)\n}', "unresolved"),
    ("entry.cts", 'class X { static ok = LO < a && b >\nrequire(mod)\n}', "unresolved"),
    ("entry.cts", 'class X { static ok = a < b != c >\nrequire(mod)\n}', "unresolved"),
    ("entry.cts", 'class X { static ok = a < b == c >\nrequire(mod)\n}', "unresolved"),
    ("entry.cts", 'class X { static ok = a < b || c >\nrequire(mod)\n}', "unresolved"),
    ("entry.cts", 'function f(): null | { a: number } { return null; }\n/["]/.test(s); require("events")', "external"),
    ("entry.cjs", 'class C {\n class = 1\n x = {} / 2; m() { require("events"); } // /\n}', "external"),
])
def test_jsts_r7_expression_context(path, source, kind):
    sink = scan({path: source})
    assert not sink.errors
    [ref] = sink.refs
    assert (ref.candidates[0].kind, ref.candidates[0].target) == (kind, "events" if kind == "external" else "")


@pytest.mark.parametrize(("source", "loader"), [
    ('if (c) (require)("events");', "require"),
    ('if (c) {} else (require)("events");', "require"),
    ('{} (require)("events");', "require"),
    ('function f() {} (require)("events");', "require"),
    ('const f = () => (require)("events");', "require"),
    ('function f() { return (require)("events"); }', "require"),
    ('(0, require)("events");', "require"),
    ('(require as any)("events");', "require"),
    ('(require as Foo | Bar)("events");', "require"),
    ('(require)<T>("events");', "require"),
    ('require!("events");', "require"),
    ('(module).require("events");', "module.require"),
    ('(module)?.require("events");', "module.require"),
    ('module!.require("events");', "module.require"),
    ('module.require!("events");', "module.require"),
    ('((module)!.require as Fn)("events");', "module.require"),
    ('(require as Loader<string>)("events");', "require"),
    ('(module as Foo<Bar>).require("events");', "module.require"),
    ('(require as A extends B ? C : D)("events");', "require"),
    ('(require as T extends U ? Loader<string> : Other<number>)("events");', "require"),
    ('let ready\n(require)("events");', "require"),
    ('export let ready\n(require)("events");', "require"),
    ('let a = 1, b\n(require)("events");', "require"),
    ('type T = string\n(require)("events");', "require"),
    ('z as Foo<Bar>\n(require)("events");', "require"),
    ('const x = z as Foo\n(require)("events");', "require"),
    ('z satisfies Foo\n(require)("events");', "require"),
    ('while (1) { break\n(require)("events"); }', "require"),
    ('while (1) { continue\n(require)("events"); }', "require"),
    ('debugger\n(require)("events");', "require"),
    ('declare const x: number\n(require)("events");', "require"),
    ('let a,\n b\n(require)("events");', "require"),
    ('type T =\n  | string\n  | number\n(require)("events");', "require"),
    ('z as\n  Foo\n(require)("events");', "require"),
    ('const x = z as\n  Foo<Bar>\n(require)("events");', "require"),
    ('let x:\n  Foo\n(require)("events");', "require"),
    ('L: let ready\n(require)("events");', "require"),
])
def test_jsts_r7_grouped_loader(source, loader):
    [ref] = scan({"entry.cts": source}).refs
    assert json.loads(ref.raw_operand) == [loader, "events"]
    assert ref.candidates[0].target == "events"


@pytest.mark.parametrize("source", [
    'factory(require)("events");',
    'factory\n(require)("events");',
    '(require as Fn && format)("events");',
    '(require as Fn ? other : third)("events");',
    '(require as A extends B ? C : D && other)("events");',
    'const x = f\n(require)("events");',
    'let a, b = f\n(require)("events");',
    'obj.break\n(require)("events");',
    'type = f\n(require)("events");',
    '(z as Foo)\n(require)("events");',
    'foo(z as Foo)\n(require)("events");',
    'z as Foo + bar\n(require)("events");',
    'import.meta\n(require)("events");',
    'export default f\n(require)("events");',
    'class A { case(x: number): { require(m: string): void } { return x as any; } }',
    'const x = factory<A,B>\n(require)("events");',
    'const x = factory<A, Box<B, C>>\n(require)("events");',
    'let ready\nfactory\n(require)("events");',
    'type T = string\nfactory\n(require)("events");',
    'let a = 1,\n b = f\n(require)("events");',
    'while (1) { break\nfactory\n(require)("events"); }',
    'factory?.(require)("events");',
    'factory?.\n(require)("events");',
    'factory<T>(require)("events");',
    'factory!(require)("events");',
    'factory(module).require("events");',
    'factory?.(module).require("events");',
    'function f(loader: { require(id: string): unknown }) { return loader; }',
    'function f(loader?: { require(id: string): unknown }) { return loader; }',
    'let loader: { require(id: string): unknown } | null = null;',
    'function f(): { require(id: string): unknown } | null { return null; }',
    'type T = Base & { foo(): void; require(id: string): unknown };',
    'for (const x of { *[Symbol.iterator]() { yield 1; }, require() { return 0; } }) {}',
])
def test_jsts_r7_non_loader_context(source):
    sink = scan({"entry.cts": source})
    assert not sink.errors and not sink.refs


@pytest.mark.parametrize(("source", "kind"), [
    ('class C { require = 1; m() { return require("events"); } }', "external"),
    ('class C { x = 0\n static require = 1\n m() { return require("events"); } }', "external"),
    ('type module = number; const x = 1 as module; module.require("events");', "external"),
    ('class C { m(require: Fn): T { return `${require("events")}`; } }', "unresolved"),
    ('const o = { m(require: Fn): { name: string } { return { name: `${require("events")}` }; } };', "unresolved"),
    ('import { loader as require } from "other"; require("events");', "unresolved"),
    ('import type { Loader as require } from "other"; require("events");', "external"),
    ('import { type Loader as require } from "other"; require("events");', "external"),
    ('import { type as require } from "other"; require("events");', "unresolved"),
    ('import { require } from "other"; require("events");', "unresolved"),
    ('import { type as as require } from "other"; require("events");', "external"),
    ('class A { case(require: (x: string) => void): void { require("events"); } }', "unresolved"),
    ('const o = { case(require: (x: string) => void): void { require("events"); } };', "unresolved"),
    ('import "other"\n(require)("events");', "external"),
    ('import z from "other"\n(require)("events");', "external"),
    ('export * from "other"\n(require)("events");', "external"),
    ('import z from\n"other"\n(require)("events");', "external"),
    ('import\n"other"\n(require)("events");', "external"),
    ('switch (x) { case isFoo(x): { require(mod); break; } }', "unresolved"),
    ('switch (x) { case (A): { import(mod); break; } }', "unresolved"),
])
def test_jsts_r7_loader_bindings(source, kind):
    refs = scan({"entry.ts": source}).refs
    assert refs[-1].candidates[0].kind == kind


def test_js_lexer_consumes_all_bmp_alphabetic_identifier_starts():
    # Run in a child so a progress regression fails with a timeout.
    import subprocess
    import sys

    result = subprocess.run([sys.executable, "-c", """
from goodfence.langs._cfamily_lex import lex_cfamily
starts = [chr(i) for i in range(0x10000) if chr(i).isalpha()]
identifiers = [ch + 'x' for ch in starts]
source = ';'.join(identifiers)
tokens = lex_cfamily(source, js_regex_literals=True)
assert [t.raw for t in tokens if t.kind == 'IDENT'] == identifiers
assert all(t.start < t.end for t in tokens) and tokens[-1].end == len(source)
"""], capture_output=True, text=True, timeout=20)
    assert result.returncode == 0, result.stderr
