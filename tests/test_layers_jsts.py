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
    ('new require("events");', "events", "goodfence-layer-forbidden"),
    ('require("../node_modules/react")', "react", "goodfence-layer-unresolved"),
])
def test_jsts_external_rule_checks_initializers_and_relative_node_modules(tmp_path, capsys, source, package, finding):
    path = "app/entry.ts"
    repo = _external_repo(tmp_path, package, path)
    put(repo, path, source)
    git_commit_all(repo, "add loader")
    rc, report = run_check_json(repo, "--ci", "--target", "main", capsys=capsys)
    assert rc == 1
    assert [(item["rule"], item["file"]) for item in report["findings"]] == [(finding, path)]


def _external_repo(tmp_path, package="events", path="app/seed.ts"):
    repo = tmp_path / "repo"
    git_init_and_commit(repo, {path: ""})
    boundary = rule("jsts", ("app/**",), externals=(package,))
    configure(repo, boundary)
    seed(repo, boundary)
    git_commit_all(repo, "protect external boundary")
    git_run(repo, "checkout", "-b", "candidate")
    return repo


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
    ('let ready;\nL: while (0) { break L; }\n(require)("events");', "require"),
    ('L: { break L; }\n(require)("events");', "require"),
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


@pytest.mark.parametrize(("path", "source", "expected"), [
    ("entry.js", 'import defer * as ns from "./mod.js";', [("js-import", "value")]),
    ("entry.mjs", 'import defer * as ns from "./mod.js" with { type: "json" };', [("js-import", "value")]),
    ("entry.ts", 'import defer * as ns from "./mod.js";\nns.run();', [("js-import", "value")]),
    ("entry.js", 'import defer from "./mod.js";', [("js-import", "value")]),
    ("entry.ts", 'import { type as } from "./mod.js";', [("js-import", "type-only")]),
    ("entry.ts", 'export { type as } from "./mod.js";', [("js-export", "type-only")]),
    ("entry.ts", 'import { type as Foo } from "./mod.js";', [("js-import", "value")]),
    ("entry.ts", 'import { type as as Foo } from "./mod.js";', [("js-import", "type-only")]),
    ("entry.ts", 'import { type as, valueName } from "./mod.js";', [("js-import", "value")]),
    ("entry.ts", 'export { type as Foo } from "./mod.js";', [("js-export", "value")]),
    ("entry.ts", 'type Z = import("./mod").Foo;', [("js-import", "type-only")]),
    ("entry.ts", 'let x: import("./mod").Foo = f(Array<import("./mod").Bar>());', [("js-import", "type-only")] * 2),
    # A non-literal or trailing-comma `import(...)` is never erased: it fails closed as a runtime load.
    ("entry.ts", 'type Z = import(Y);', [("js-load", "import")]),
    ("entry.ts", 'let x: import(Y);', [("js-load", "import")]),
    ("entry.ts", 'type Z = import("./mod",).T;\nimport("./mod",);', [("js-load", "import")] * 2),
    ("entry.ts", 'const m = import(Y);', [("js-load", "import")]),
    ("entry.ts", 'const t = typeof import("./mod");', [("js-load", "import")]),
    ("entry.ts", 'const o = { a: import(Y) }, v = c ? a : import(Y);', [("js-load", "import")] * 2),
    ("entry.ts", 'switch (x) { case (A): import(Y); }', [("js-load", "import")]),
    # Node evaluates the module body under `new`: every constructed loader stays a load.
    ("entry.js", 'new require("x");\nnew require();\nnew (require)("x");', [("js-load", "require")] * 3),
    ("entry.js", 'new module.require("x");\nnew\nrequire("x");', [("js-load", "module.require"), ("js-load", "require")]),
    ("entry.ts", 'new require("x").Foo();', [("js-load", "require")]),
    ("entry.js", 'new (require("x"))();', [("js-load", "require")]),
    ("entry.js", 'x.new\nrequire("x");', [("js-load", "require")]),
    ("entry.ts", '(<any>require)("x");', [("js-load", "require")]),
    ("entry.cts", '(<A><B>require)("x");', [("js-load", "require")]),
    ("entry.ts", '(require satisfies Fn)("x");', [("js-load", "require")]),
    ("entry.tsx", '(<any>require)("x");', []),
    ("entry.ts", '(<A<B>>require)("x");\n(<Record<string, any>>require)("x");\n(0, <any>require)("x");',
     [("js-load", "require")] * 3),
    ("entry.tsx", '(<A<B>>require)("x");\n(<Record<string, any>>require)("x");\n(0, <any>require)("x");', []),
    # Comparisons pair `<`/`>` across arguments; only genuine type lists classify `import(...)` as a type.
    ("entry.ts", 'f(a < b, import(Y) > c);\nx = a < import("./mod") > c;', [("js-load", "import")] * 2),
    ("entry.ts", 'f(a < f(b, import("./mod")) > (c));', [("js-load", "import")]),
    ("entry.ts", 'L: import(Y);\nx;\nM: import(Y);\nif (c) { N: import(Y); }', [("js-load", "import")] * 3),
    ("entry.ts", 'x = a | import(Y);\nf(a & import(Y));\nx = [import(Y)];', [("js-load", "import")] * 3),
    ("entry.ts", 'const f = () => import(Y), g = (a): (B) => import(Y);', [("js-load", "import")] * 2),
    ("entry.ts", 'class C extends import(Y) { m() { L: import(Y); } }', [("js-load", "import")] * 2),
    ("entry.ts", 'function f() { return typeof import("./mod"); }', [("js-load", "import")]),
    ("entry.ts", 'type Z = (import("./mod").T);\ntype U = A | import("./mod").T & import("./mod").V;',
     [("js-import", "type-only")] * 3),
    ("entry.ts", 'type Z = [import("./mod").T];\nconst {a}: import("./mod").T = v;', [("js-import", "type-only")] * 2),
    ("entry.ts", 'class C<T = import("./mod").T> { x = 1; p?: import("./mod").T; q: import("./mod").T; }',
     [("js-import", "type-only")] * 3),
    ("entry.ts", 'type M<T = import("./mod").T> = T;\ntype A = () => import("./mod").T;', [("js-import", "type-only")] * 2),
    ("entry.ts", 'interface X extends import("./mod").T { [k: string]: import("./mod").T }', [("js-import", "type-only")] * 2),
    ("entry.ts", 'type A = import("./mod", { with: { "resolution-mode": "import" } }).T;', [("js-import", "type-only")]),
    ("entry.ts", '(require satisfies Fn && other)("x");', []),
    ("entry.ts", 'f(<any>require)("x");', []),
])
def test_jsts_oracle_phase1_forms(path, source, expected):
    sink = scan({path: source, "mod.ts": "", "Y.ts": ""})
    assert not sink.errors
    assert [(ref.site.form, ref.site.provenance) for ref in sink.refs] == expected


def test_jsts_oracle_phase1_legacy_graph_parity():
    files = {"a.js": 'import defer * as ns from "./b"; import { type as } from "./c";\n'
                     'new require("./d"); require("./e"); x.new\nrequire("./f");',
             "b.js": "", "c.ts": "", "d.js": "", "e.js": "", "f.js": ""}
    graph = scan_jsts(files)[3]["jsts:root"]
    assert graph.edges["a.js"] == ("b.js", "d.js", "e.js", "f.js")


# Each source loads `Y` (or the literal module) at runtime in Node with type stripping.
R3_RUNTIME = [
    'switch (x) { case a, b: import(Y); }',
    'switch (x) { case a, [1]: import(Y); }',
    'switch (x) { case a, {}: import(Y); }',
    'switch (x) { case c ? a : (b): import(Y); }',
    'switch (x) { case c ? d ? a : b : (e): import(Y); }',
    'switch (x) { case (c ? a : b), d: import(Y); }',
    'const as = 1; const z = as | (import(Y) as any);',
    'const as = 1; const z = as | import(Y);',
    'const as = 1; const z = as & import(Y);',
    'const as = 1; f(as | import(Y));',
    'const as = 1; let y = 2; const z = y\nas | import(Y);',
    'const satisfies = 1; const z = satisfies | import(Y);',
    'const interface = 1; const z = interface | import(Y);',
    'const interface = 1; const z = interface & import(Y);',
    *(f'function f({word}: number, Y: string) {{ {word}\nL: import(Y); }}'
      for word in ("readonly", "abstract", "override", "declare", "accessor", "static", "public")),
    'function f(type: any, foo: any, Y: string) { type\nfoo = import(Y); }',
    'const type = 1, k = "a"; let X;\ntype\nX = { [k]: import(Y) }',
]
R3_COMPARISONS = [
    'f(a < b + 1, import("./mod") > (c));',
    'const x = a < b, y = import("./mod") > (c);',
    'f(a < b ? 1 : 2, import("./mod") > (c));',
    'f(a < b ?? 1, import("./mod") > (c));',
    'x = [a < b + 1, import("./mod") > (c)];',
    *(f'f(a < b {op} 1, import("./mod") > (c));' for op in ("-", "*", "/", "%", "**", "<=")),
    'f(a < b, y = import("./mod") > (c));',
    'f(a < class extends B {} ? 1 : 2, import("./mod") > (c));',
]
R3_TYPES = [  # Unambiguous type syntax that Node never evaluates.
    ('type X = { [k: string]: import("./mod").T }', 1),
    ('type X = { a: string; b: import("./mod").T }', 1),
    ('x = a\ntype X = { [k: string]: import("./mod").T }', 1),
    ('type F = <T = import("./mod").T>() => T;\nconst g = <T = import("./mod").T>() => 1;', 2),
    ('function* g<T = import("./mod").T>() {}\nexport class C<A, T = import("./mod").T> {}', 2),
    ('f(a < -1, import("./mod") > (c));\nconst z = y as | import("./mod").T;', 2),
    ('let v: X<A extends B ? C : D, import("./mod").T>;\nlet w: Map<string, import("./mod").T>;', 2),
    ('class C { constructor(private readonly p: import("./mod").T) {} readonly q: import("./mod").T; }', 2),
    ('interface I { a: string, b: import("./mod").T }\ninterface J extends import("./mod").T {}', 2),
    ('function f(a, b: import("./mod").T) {}\nconst a = 1, {b}: import("./mod").T = v;', 2),
]


@pytest.mark.parametrize("source", R3_RUNTIME + R3_COMPARISONS)
def test_jsts_r3_ambiguous_type_positions_stay_runtime_loads(source):
    sink = scan({"entry.ts": source, "mod.ts": "", "Y.ts": ""})
    assert not sink.errors
    assert [(ref.site.form, ref.site.provenance) for ref in sink.refs] == [("js-load", "import")]


@pytest.mark.parametrize(("source", "count"), R3_TYPES)
def test_jsts_r3_unambiguous_type_positions_stay_type_only(source, count):
    sink = scan({"entry.ts": source, "mod.ts": "", "Y.ts": ""})
    assert not sink.errors
    assert [(ref.site.form, ref.site.provenance) for ref in sink.refs] == [("js-import", "type-only")] * count


def test_jsts_r3_check_ci_blocks_every_type_position_bypass(tmp_path, capsys):
    repo = _external_repo(tmp_path)
    expected = set()
    for n, source in enumerate(R3_RUNTIME):
        put(repo, path := f"app/runtime_{n:02d}.ts", source)
        expected.add(("goodfence-layer-unresolved", path))
    for n, source in enumerate(R3_COMPARISONS):
        put(repo, path := f"app/compare_{n:02d}.ts", source.replace('"./mod"', '"events"'))
        expected.add(("goodfence-layer-forbidden", path))
    git_commit_all(repo, "add loaders")
    rc, report = run_check_json(repo, "--ci", "--target", "main", capsys=capsys)
    assert rc == 1
    assert {(item["rule"], item["file"]) for item in report["findings"]} == expected
    assert len(report["findings"]) == len(expected)


# R4: each `import(Y)` below loads `Y` at runtime; the literal variant must stay a load too.
R4_RUNTIME = [
    'switch (1) { case {} && (1): import(Y); }',
    'switch (1) { case {}, (1): import(Y); }', 'switch (1) { case function() {} && (1): import(Y); }',
    'switch (1) { case () => {}, (1): import(Y); }',
    'switch (x) { case 1: { foo(); } case (2): import(Y); }',
    'function f() { return as(import(Y)); }', 'function f() { return as | import(Y); }',
    'function f() { return as[import(Y) as any]; }', 'throw as | import(Y);',
    'if (c) as(import(Y));', 'while (c) as(import(Y));', 'for (;;) as(import(Y));',
    '{} satisfies | import(Y);', 'if (c) {} else satisfies | import(Y);',
    'if (c) {} as | import(Y);', 'function h() {} as | import(Y);', 'try {} finally {} as | import(Y);',
    'const ok =\n type in await { a: import(Y) };', '(\n type in await { a: import(Y) }\n);',
    'class C extends (function () { L: import(Y); return class {}; }()) {}',
    'class C extends [function () { L: import(Y); return class {}; }()][0] {}',
    'class C extends function () { L: import(Y); } {}',
    'interface\nfunction run() { L: import(Y); }',
    'const v = cond ? (): number => (1) : import(Y);',
    'const v = cond ? function(): number { return 1; }() : import(Y);',
]
R4_NON_LITERAL = ['type Z = import(Y);', 'let x: import(Y);', 'type Z = import(Y).T;', 'let v: Map<string, import(Y)>;']
R4_LITERAL = [  # Literal-only shapes: comparisons, trailing commas and expression syntax inside `<...>`.
    'import("./mod",);', 'type Z = import("./mod",).T;', 'export default as | import("./mod",);',
    'f(a < b, import("./mod") > .5);', 'f(a < b += 1, import("./mod") > (c));',
    'f(a < g(b), import("./mod") > (c));', 'f(a < g<T>(b), import("./mod") > (c));',
    'f(a < g`x`, import("./mod") > (c));', 'f(a < (b + 1), import("./mod") > (c));',
    'f(a < [1 + 2], import("./mod") > (c));', 'f(a < { k: 1 + 2 }, import("./mod") > (c));',
    'f(a < (b = 1), import("./mod") > (c));', 'f(a < b => 1, import("./mod") > (c));',
    'f(a < void 0, import("./mod") > (c));', 'f(a < new C, import("./mod") > (c));',
]
R4_REQUIRE = [
    'switch (1) { case {} && (1): { require(Y); } }',
    'const v = cond ? (): number => (1) : { a: require(Y) };',
    'const v = cond ? function(): number { return 1; }() : { a: require(Y) };',
]
R4_TYPES = [  # Genuine type syntax next to the tightened rules stays type-only.
    'let v: Map<void, import("./mod").T>;',
    'let v: Fn<() => void, import("./mod").T>;',
    'let v: Fn<{ a(): void; get b(): number }, import("./mod").T>;',
    'let v: Fn<{ -readonly [K in keyof T as `x${K}`]-?: T[K] }, import("./mod").T>;',
    'let v: Fn<(...a: any[]) => -1, import("./mod").T>;',
    'let v: Fn<[...A, B], import("./mod").T>;',
    'let v: Fn<(<T = X>() => T), import("./mod").T>;',
    'let v: Fn<A extends `a${string}` ? 1 : 2, import("./mod").T>;',
    'let v: Fn<keyof (A | B), typeof import("./mod")>;',
    'type X = { a: import("./mod").T }\ntype W = { b: string }',
    'x = a\ntype X = { [k: string]: import("./mod").T }',
    'class C { a: string; b: import("./mod").T }\ninterface I { a: import("./mod").T }',
    'switch (x) { case 1: { let v: import("./mod").T; } }',
]


def _r4_literal(source, spec):
    return source.replace("import(Y)", f'import("{spec}")').replace("require(Y)", f'require("{spec}")')


def _r4_refs(source):
    sink = scan({"entry.ts": source, "mod.ts": "", "Y.ts": ""})
    assert not sink.errors
    return [(ref.site.form, ref.site.provenance,
             json.loads(ref.raw_operand)[0] if ref.site.form == "js-load" else ref.raw_operand) for ref in sink.refs]


@pytest.mark.parametrize("source", R4_RUNTIME + R4_NON_LITERAL + R4_LITERAL + [_r4_literal(s, "./mod") for s in R4_RUNTIME])
def test_jsts_r4_import_loads_are_never_erased(source):
    assert _r4_refs(source) == [("js-load", "import", "import")]


@pytest.mark.parametrize("source", R4_REQUIRE + [_r4_literal(s, "./mod") for s in R4_REQUIRE])
def test_jsts_r4_case_and_ternary_braces_keep_require(source):
    assert _r4_refs(source) == [("js-load", "require", "require")]


@pytest.mark.parametrize("source", R4_TYPES)
def test_jsts_r4_type_syntax_stays_type_only(source):
    refs = _r4_refs(source)
    assert refs and set(refs) == {("js-import", "type-only", "./mod")}


def test_jsts_r4_check_ci_blocks_every_erasure_bypass(tmp_path, capsys):
    repo = _external_repo(tmp_path)
    expected = {}
    for n, source in enumerate(R4_RUNTIME + R4_NON_LITERAL + R4_REQUIRE):
        put(repo, path := f"app/dynamic_{n:02d}.ts", source)
        expected[path] = ("goodfence-layer-unresolved", "require" if "require(" in source else "import")
    for n, source in enumerate([_r4_literal(s, "events") for s in R4_RUNTIME + R4_REQUIRE]
                               + [s.replace('"./mod"', '"events"') for s in R4_LITERAL]):
        put(repo, path := f"app/literal_{n:02d}.ts", source)
        expected[path] = ("goodfence-layer-forbidden", "require" if "require(" in source else "import")
    _check_loaders(repo, expected, capsys)


def _check_loaders(repo, expected, capsys):
    git_commit_all(repo, "add loaders")
    rc, report = run_check_json(repo, "--ci", "--target", "main", capsys=capsys)
    assert rc == 1
    assert len(report["findings"]) == len(expected)
    assert {item["file"] for item in report["findings"]} == set(expected)
    for item in report["findings"]:
        rule_name, loader = expected[item["file"]]
        assert item["rule"] == rule_name
        assert f"js-load operand '[\"{loader}\"," in item["detail"] and f"({loader})." in item["detail"]


# R5: runtime `{ ... }` blocks after typed arrows, ternaries and case labels are never TS object types.
R5_ARROWS = [
    'export const load = (name: string): void => { require(name); };',
    'export const load = (name: string): void => { import(name); };',
    'export const load = <T>(name: string): T => { require(name); return null as T; };',
    'export const load = async (name: string): Promise<void> => { await 0; import(name); };',
    'const f = (n: string): void => { require(("events")); };', 'const f = (n: string): void => { import(("events")); };',
    'class C { m = (n): void => { require(n); }; }',
    'const f = (n): (A) => { require(n); };', 'const f = (n): (string | number) => { import(n); };',
    'const f = (n): { a: B } => { require(n); };', 'const f = (n): asserts n is T => { import(n); };',
]
R5_TERNARY = [
    'const v = cond ? (): number => (1) : { a:\nimport(Y) };',
    'const v = cond ? function(): number { return 1; }() : { a:\nimport(Y) };',
    'const v = cond ? (): number => (1) : { x: (() => { import(Y); })() };',
    'f(cond ? (): number => x : { a:\nimport(Y) });', 'f(cond ? (): number => x : { a: (() => { import(Y); })() });',
]
R5_TERNARY += [source.replace("import(Y)", "require(Y)") for source in R5_TERNARY]
R5_CASE = [
    *(f'switch (x) {{ case (): number => 1, (1): {{ {call}; }} }}'
      for call in ("import(Y)", "require(Y)", "import(a + b)", "require(a + b)")),
    'switch (x) { case function(): number { return 1; } && (1): { import(Y); } }',
    'switch (x) { case function(): number { return 1; } && (1): { require(Y); } }',
    'switch (x) { case (x): T => x, (1): { require(Y); } }',
]
R5_LITERAL = [  # Literal loads that stayed runtime syntax but were classified type-only.
    'switch (1) { case (): typeof Object.is => Object.is, (1): import("events"); }',
    'switch (x) { case (): number => 1, (1): import("events"); }',
    'switch (x) { case function(): number { return 1; } && (1): import("events"); }',
    'f(a < (1, b), import("events") > (c));', 'f(a < { ...b }, import("events") > (c));',
    'f(a < `x${b + 1}`, import("events") > (c));', 'f(a < `${g()}`, import("events") > (c));',
    'f(a < (b ? 1 : 2), import("events") > (c));', 'f(a < [b ? 1 : 2], import("events") > (c));',
    'f(a < (() => { return 1; }), import("events") > (c));',
    'export const load = (name: string): void => { require("events"); };',
    'export const load = (name: string): void => { import("events"); };',
]
R5_RETURNS = [
    ('export function f(is: unknown): asserts is { const Y = "events"; require(Y); }', "f"),
    ('export function f(keyof: unknown): asserts keyof { const Y = "events"; require(Y); }', "f"),
    ('type is = number; function f(): is { const Y = "events"; require(Y); return 1; }', "f"),
    ('const is = 1; function f(): typeof is { const Y = "events"; require(Y); return 1; }', "f"),
    ('const keyof = 1; function f(): typeof keyof { const Y = "events"; require(Y); return 1; }', "f"),
    ('type is = number; class C { m(): is { const Y = "events"; require(Y); return 1; } }', "C::m"),
    ('type is = number; function f(): string | is { const Y = "events"; require(Y); return 1; }', "f"),
    ('type is = number; function f<T, U>(): T extends U ? number : is '
     '{ const Y = "events"; require(Y); return 1 as any; }', "f"),
    ('type is = number; function f(): (x: number) => is { const Y = "events"; require(Y); return () => 1; }', "f"),
    ('type is = number; function f(v: unknown): v is is { const Y = "events"; require(Y); return true; }', "f"),
    ('type A = number; function f(): ' + 'A | ' * 70 +
     'typeof Object.is { const Y = "events"; require(Y); return Object.is; }', "f"),
    ('function f(v: unknown): v is { a: string } { require(Y); return true; }', "f"),
    ('function f(): keyof { a: string } { require(Y); return "a"; }', "f"),
]
R5_DECLARATIONS = [  # Genuine TS method signatures and method bodies named like loaders declare nothing.
    'interface I { require(x: string): void; import(id: string): Promise<void>; }',
    'function f(): { require(x: string): void } { return x; }', 'type F = (x: number) => { require(x: string): void };',
    'let g: (x: number) => { import(id: string): void; require(...a: any[]): void };',
    'class K { require(x) { return 1; } import(id: string): void {} }',
    'const o = { require(x: string): void {}, import(id) { return id; } };',
]
R5_TYPES = [  # Nested type syntax beside the tightened comparison rules stays type-only.
    'let v: Fn<((a, b) => T), import("./mod").T>;', 'let v: Fn<[...T], import("./mod").T>;',
    'let v: Fn<[A?, B?], import("./mod").T>;', 'let v: Fn<(...args: T) => R, import("./mod").T>;',
    'let v: Fn<`foo`, import("./mod").T>;', 'let v: Fn<`a${A | B}`, import("./mod").T>;',
    'let v: Fn<(A extends Map<K, V> ? X : Y), import("./mod").T>;',
    'let v: Fn<{ m?(a, b): void; return: T }, import("./mod").T>;', 'let v: Fn<(a: Map<K, V>, b?: T) => R, import("./mod").T>;',
]
# R6: comma-bearing generic and object return types inside a case label never end it early.
R5_CASE += [
    'switch (x) { case (): Map<string, number> => 1, (1): { require(Y); } }',
    'switch (x) { case (): Map<string, { a: T }> | null => 1, (1): { import(Y); } }',
    'switch (x) { case (): Fn<A extends B ? C : D, E> => 1, (1): { require(Y); } }',
    'switch (x) { case (): { a: string } => 1, (1): { require(Y); } }',
    'switch (x) { case function(): { a: string } { return 1; } && (1): { require(Y); } }',
    'switch (x) { case function(): { a: T } | null { return 1; } && (1): { import(Y); } }',
    'switch (x) { case ((): Map<string, number> => { require(Y); return new Map(); }): break; }',
    'switch (x) { case ((): { a: string } => { require(Y); return { a: "" }; }): break; }',
    'switch (x) { case (function(): { a: string } { require(Y); return { a: "" }; }): break; }',
    'switch (x) { case 1: a < b\ncase c > function(): T {} && (1): { require(Y); } }',  # `<`/`>` span two labels.
    'switch (x) { case a < c ? b > function(): T {} : (1): { require(Y); } }',  # `<`/`>` span a ternary `?`.
    # Object return annotations must not turn the following runtime block into a type.
    'const Y = "events";\nswitch (1) { case (): keyof { a: string } => "a", (1): { require(Y); } }',
    'const Y = "events";\nswitch (1) { case (v: unknown): v is { a: string } => true, (1): { require(Y); } }',
    'const Y = "events";\nswitch (1) { case (): { a: string } extends any ? 1 : 2 => 1, (1): { require(Y); } }',
    'const Y = "events";\nswitch (1) { case function(): keyof { a: string } { return "a"; } + (1): { require(Y); } }',
    'switch (1) { case (v: unknown): asserts v is { a: string } => {}, (1): { require(Y); } }',
    'switch (1) { case function(v: unknown): v is { a: string } { return true; } + (1): { require(Y); } }',
    'switch (1) { case function(v: unknown): asserts v is { a: string } {} + (1): { require(Y); } }',
    'switch (1) { case function(): readonly { a: string }[] { return []; } + (1): { require(Y); } }',
    'switch (1) { case function(): keyof { a: string } | null { return null; } + (1): { require(Y); } }',
    'type is = number; switch (1) { case (): is => 1, (1): { require(Y); } }',
    'function f(): typeof Object.is { require(Y); return Object.is; }',
]
R5_TERNARY += [
    'const Y = "events";\nconst o = false ? (): keyof { a: string } => ("a") : { m() { require(Y); } };',
    'const o = c ? (v: unknown): v is { a: string } => (true) : { m() { require(Y); } };',
    'const o = c ? (): { a: string } extends any ? 1 : 2 => (1) : { m() { require(Y); } };',
    'const o = c ? function(): keyof { a: string } { return "a"; }() : { m() { require(Y); } };',
    'const o = c ? function(): readonly { a: typeof Y }[] { return []; }() : { m() { require(Y); } };',
]
# Return annotations nest their own commas, arrows and conditional colons inside the expression.
for result in (
    "typeof Object.is", "typeof obj.extends", "Foo.is", "Foo.extends", "typeof a.is.b", "typeof a.extends.b",
    "typeof Object.is | { a: 1 }", "keyof { a: 1 } | typeof Object.is", "T extends U ? keyof { a: 1 } : typeof Object.is",
    "keyof { a: string } | Map<string, number>", "T extends U ? { a: string } : number", "T extends U ? { a: 1 } : is",
    "{ a: string } extends any ? { b: 1 } : { c: 2 }", "keyof { a: string } extends string ? 1 : 2",
    "() => { a: string }", "new () => { a: string }", "abstract new <K, V>() => Promise<Map<K, V>>",
    "T extends U ? V extends W ? (X) : { a: T } : readonly { b: V }[]", "is", "string | is", "is | string",
    "T extends infer X extends string ? { a: X } : never", "| keyof { a: string } | type",
    "asserts v is keyof { a: string } & Map<K, Promise<{ b: V }>>[K]", "typeof Object.is extends any ? { a: 1 } : { b: 2 }",
):
    params = "(v: unknown)" if result.startswith("asserts") else "()"
    for expr, tail, call in ((f"function{params}: {result} {{ throw 1; }}", " +", "()"),
                             (f"{params}: {result} => 1", ",", "")):
        for loader in ("require", "import"):
            R5_CASE.append(f"switch (1) {{ case {expr}{tail} (1): {{ {loader}(Y); }} }}")
            R5_TERNARY.append(f"const o = c ? {expr}{call} : {{ m() {{ {loader}(Y); }} }};")

_R6_NESTED = [  # Statements, ASI and value operators nested in `<...>` are never type syntax.
    '(() => { const x = 1\n return x })', '(() => { if (a) return 1 })', '(() => { while (a) break })',
    '(() => { for (let i = 0; i < 1; i++) break })', '(() => { L: break L })', '(b < c)', '[b > c]',
    *(f'`${{{hole}}}`' for hole in ('b, c', 'void b', 'b instanceof c', 'new Foo()', 'await p', 'delete o.k',
                                    'b in c', '(b < c)', '(a, b)', 'f()', 'b as C', 'b<c')),
]
R5_LITERAL += [
    'switch (x) { case ((): Map<string, number> => { import("events"); return new Map(); }): break; }',
    *(f'f < {inner}, import("events") > g;' for inner in _R6_NESTED),
    *(f'f(a < {inner}, import("events") > (c));' for inner in _R6_NESTED),
]
R5_DECLARATIONS += [
    *(f'declare function f({n}: unknown): asserts {n} is {{ require(x: string): void }};'
      for n in ("asserts", "is", "keyof", "readonly", "unique", "infer")),
    'interface I { require(x: Map<string, number>): void; import(id: Map<string, number>): Promise<void>; }',
    'interface WithImplicitReturn { import(id: string); import(a, { b }: T)\n require(x?: Map<K, V>); }',
    'declare function f(): (x: number) => { require(x: string): void };',
    'declare function f(): T extends U ? { require(x: string): void } : { import(id: string): void };',
    'type C = abstract new <K, V>() => { require(x: K): V };',
    'function f(): (x: number) => { import(id: string): void } { return g; }',
]
R5_TYPES += [
    'type Pair<A, B> = [A, B]; export type F<K extends string> = Pair<`x${(K)}`, import("./mod").T>;',
    'let v: Fn<`x${(A | B)}`, import("./mod").T>;',
    'let v: Fn<`x${keyof (A | B)}${typeof b.c}${M<K, [A, B]>[0]}`, import("./mod").T>;',
    'let v: Fn<{ if(a): void; while(): T; get return(): T; do: U }, import("./mod").T>;',
    'switch (x) { case 1: let v: Map<string, import("./mod").T>; }',
    'switch (x) { case 1: { const f = (a: X): Map<K, import("./mod").T> => g(a); } }',
    'switch (x) { case k: let v: Map<string, { a: T }> | import("./mod").T; }',
    'type F = (v: unknown) => v is { a: string } & Map<K, import("./mod").T>;',
]

# R7: a type named `is` can end an annotation immediately before a runtime block.
_R7_BLOCK = '{ const Y = "events"; require(Y); }'
_R7_TYPE = 'type is = { a: number }; '
for op in ("keyof", "readonly"):
    cond, split = f"T extends number ? string : {op} is", f"{op}\nis"
    for head in (f"let x: {op} is", f"var x: {op} is", f"type X<T> = {cond}"):
        R5_CASE.append(_R7_TYPE + head + '\n' + _R7_BLOCK)
    R5_CASE.append(_R7_TYPE + f'let x: {op} is\n{{ function helper() {_R7_BLOCK} helper(); }}')
    for result in (cond, split):
        R5_CASE.append(_R7_TYPE + f'switch (1) {{ case (): {result} => "a", (1): {_R7_BLOCK} }}')
        R5_RETURNS.append((_R7_TYPE + f'class C<T> {{ m(): {result} {_R7_BLOCK} }}', "C::m"))
    R5_CASE.append(_R7_TYPE + f'switch (1) {{ case function(): {split} {{ return "a"; }} && (1): {_R7_BLOCK} }}')
    for result in (cond, cond.replace("string", "(string)"), split, f"() => {split}"):
        R5_RETURNS.append((_R7_TYPE + f'export function g<T>(): {result} '
                           '{ const Y = "events"; require(Y); return "a" as any; }', "g"))
for result in ("infer keyof", "infer extends", "asserts\nkeyof is"):
    R5_RETURNS.append((f'export function f(): {result} {{ const Y = "events"; require(Y); return 1 as any; }}', "f"))


def _r5_loader(source):
    return "require" if "require(" in source else "import"


@pytest.mark.parametrize("source", R5_ARROWS + R5_TERNARY + R5_CASE + R5_LITERAL
                         + [_r4_literal(s, "./mod") for s in R5_TERNARY + R5_CASE if "(Y)" in s])
def test_jsts_r5_runtime_blocks_keep_loads(source):
    loader = _r5_loader(source)
    assert _r4_refs(source) == [("js-load", loader, loader)]


@pytest.mark.parametrize(("source", "name"), R5_RETURNS)
def test_jsts_r5_return_type_preserves_body(source, name):
    assert _r4_refs(source) == [("js-load", "require", "require")]
    assert [f.fn_id for f in scan_jsts({"entry.ts": source})[0]] == [f"entry.ts::{name}"]


@pytest.mark.parametrize("source", R5_DECLARATIONS)
def test_jsts_r5_method_signatures_stay_declarations(source):
    assert _r4_refs(source) == []
    assert not source.startswith("declare ") or not scan_jsts({"entry.ts": source})[0]


@pytest.mark.parametrize("source", R5_TYPES)
def test_jsts_r5_type_syntax_stays_type_only(source):
    assert _r4_refs(source) == [("js-import", "type-only", "./mod")]


@pytest.mark.parametrize(("source", "loaders"), [
    ('interface I { require(x: string): void }\nrequire(("x"));', ["require"]),
    ('type T = { require(("x")); import(a + b); require(f()); import(Y); }', ["require", "import"] * 2),
    ('type T = { require(a, ...b): void; import(id): T; require({ a }, [b]?): void; }', []),
    ('interface I { import(id: string); }\nimport(Y); require(Y);', ["import", "require"]),
    ('type T = { import(c ? a : b); import(a, b); import(a = b); require(a = b < c, d > e); }', ["import"] * 3 + ["require"]),
])
def test_jsts_r5_only_parameter_lists_declare_loader_members(source, loaders):
    assert _r4_refs(source) == [("js-load", loader, loader) for loader in loaders]


def test_jsts_r5_check_ci_blocks_every_runtime_block_bypass(tmp_path, capsys):
    repo = _external_repo(tmp_path)
    sources = R5_ARROWS + R5_TERNARY + R5_CASE + R5_LITERAL + [s for s, _ in R5_RETURNS]
    sources += [_r4_literal(s, "events") for s in R5_TERNARY + R5_CASE if "(Y)" in s]
    expected = {}
    for n, source in enumerate(sources):
        put(repo, path := f"app/r5_{n:02d}.ts", source)
        literal = f'{_r5_loader(source)}("events")' in source
        expected[path] = ("goodfence-layer-forbidden" if literal else "goodfence-layer-unresolved", _r5_loader(source))
    for n, source in enumerate(R5_DECLARATIONS):
        put(repo, f"app/decl_{n:02d}.ts", source)
    _check_loaders(repo, expected, capsys)
