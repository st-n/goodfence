from __future__ import annotations

import pytest

from goodfence.langs._manifests import LOCAL_UNKNOWN_PATH, path_candidate
from goodfence.langs.rust import _rust_module_info, scan_rust
from goodfence.layers import LayerCollector, evaluate_layers
from goodfence.model import LayerKey
from tests.test_layers_manifests import Sink, index_for, rule


def test_manifest_only_unused_macro_and_absolute_use_at_same_member_row():
    files = {
        "Cargo.toml": '[workspace]\nmembers=["consumer","forbidden"]\n'
                      '[workspace.dependencies]\nrenamed={package="secret",path="forbidden"}\n',
        "consumer/Cargo.toml": '[package]\nname="consumer"\n[dependencies]\nrenamed.workspace = true\n'
                               '[build-dependencies]\nbuilder="1"\n'
                               '[target."cfg(unix)".dependencies]\nconditional="1"\n'
                               '[dev-dependencies]\nself_copy={package="consumer",path="."}\nconsumer="2"\n',
        "forbidden/Cargo.toml": '[package]\nname="secret"\n',
    }
    boundary = rule("rust", ("consumer/**",), ("forbidden/**",), dev=False)
    for additions in ({}, {"consumer/src/lib.rs": 'use ::renamed::Thing; do_it!(renamed::Thing);\n'}):
        data = {**files, **additions}
        index = index_for(data, boundary)
        assert not index.input_errors
        sink = Sink()
        scan_rust(data, layer_sink=sink, manifest_index=index)
        assert ("rust", "consumer/Cargo.toml") in sink.sources
        [denied] = [ref for ref in sink.refs if any(c.target == "forbidden/Cargo.toml" for c in ref.candidates)]
        assert (denied.source, denied.site.form, denied.site.line, denied.raw_operand) == (
            "consumer/Cargo.toml", "cargo-dep", 4, "renamed")
        assert denied.site.offset == files["consumer/Cargo.toml"].index("renamed")
        assert {ref.raw_operand for ref in sink.refs if not ref.is_dev} == {"renamed", "builder", "conditional"}
        [same_name] = [ref for ref in sink.refs if ref.is_dev]
        assert same_name.candidates[0].target == "consumer"
        assert same_name.candidates[0].kind == "external"
        assert next(ref for ref in sink.refs if ref.raw_operand == "conditional").target_scope == "cfg(unix)"
        assert next(ref for ref in sink.refs if ref.raw_operand == "builder").is_build


def test_rust_granularity_rejects_foreign_source_only_in_snapshot():
    files = {p + "/Cargo.toml": f'[package]\nname="{p}"' for p in ("importer", "target")}
    files |= {"importer/src/lib.rs": "", "target/src/lib.rs": ""}
    index = index_for(files, rule("rust", ("importer/**",), ("target/src/**",)))
    [error] = index.input_errors
    assert (error.rule_id, error.cause, error.input_path) == ("guard", "cargo-selector-granularity", "target/Cargo.toml")
    assert "target/src/**" in error.detail
    index = index_for(files, rule("rust", ("importer/src/**",), ("target/Cargo.toml",)))
    assert [error.input_path for error in index.input_errors] == ["importer/Cargo.toml"]
    assert not index_for(files, rule("rust", ("importer/src/**",), ("importer/src/**",))).input_errors


def test_rust_target_kinds_shared_module_own_library_and_include():
    files = {
        "demo/Cargo.toml": '''[package]
name = "own-crate"
build = "custom/build.rs"
[lib]
name = "custom_lib"
path = "src/entry.rs"
[[example]]
name = "explicit"
path = "custom/example.rs"
''',
        "demo/src/entry.rs": 'pub mod child;\n#[path = "../shared.rs"] mod shared;\n',
        "demo/src/child.rs": "pub struct Item;",
        "demo/src/main.rs": "use custom_lib::child::Item;",
        "demo/src/bin/one.rs": "use ::custom_lib::child::Item;",
        "demo/src/bin/nested/main.rs": "use ::custom_lib::child::Item;",
        "demo/shared.rs": "use crate::shared::Other;\n",
        "demo/tests/one.rs": '#[path = "../shared.rs"] mod shared;\nuse custom_lib::child::Item;',
        "demo/tests/nested/main.rs": "use ::custom_lib::child::Item;",
        "demo/benches/one.rs": "use ::custom_lib::child::Item;",
        "demo/examples/nested/main.rs": "use ::custom_lib::child::Item;",
        "demo/custom/example.rs": "use ::custom_lib::child::Item;",
        "demo/custom/build.rs": 'include!(r#"../shared.rs"#); include!(concat!(env!("OUT_DIR"), "/build.rs"));',
        "demo/unattached.rs": 'include!("../outside.rs");',
        "outside.rs": "",
    }
    boundary = rule("rust", ("demo/**",), ("demo/**",))
    index = index_for(files, boundary)
    assert not index.input_errors
    assert {tag for tag, _ in index.rust_packages["demo/Cargo.toml"]["roots"]} == {
        "lib", "build", "bin/own-crate", "bin/one", "bin/nested", "test/one", "test/nested",
        "bench/one", "example/nested", "example/explicit",
    }
    sink = Sink()
    scan_rust(files, layer_sink=sink, manifest_index=index)
    lib_refs = [ref for ref in sink.refs if any(c.target == "demo/src/child.rs" for c in ref.candidates)
                and ref.site.form == "rust-use"]
    assert len(lib_refs) == 8
    assert all(ref.candidates[0].kind == "path" for ref in lib_refs)
    assert any(ref.raw_operand.startswith("::custom_lib") and ref.site.offset == 0 for ref in lib_refs)
    includes = [ref for ref in sink.refs if ref.site.form == "rust-include"]
    assert any(ref.candidates[0].target == "outside.rs" for ref in includes)
    assert any(ref.candidates[0].kind == "unresolved" and ref.raw_operand.startswith("[[") for ref in includes)
    paths = [ref for ref in sink.refs if ref.site.form == "rust-path"]
    assert {(ref.source, ref.candidates[0].target) for ref in paths} == {
        ("demo/src/entry.rs", "demo/shared.rs"), ("demo/tests/one.rs", "demo/shared.rs"),
    }
    for ref in paths:
        assert files[ref.source][ref.site.offset:].startswith("mod shared")


def _test_target(extra, *, root="tests/common/wrapper.rs", declaration='#[path = "../foo.rs"] mod foo;'):
    # Do not let Cargo auto-discover foo.rs as a second integration-test root.
    files = {
        "Cargo.toml": f'[package]\nname="demo"\nautotests=false\n[[test]]\nname="wrapper"\npath="{root}"',
        root: declaration,
        "tests/foo.rs": "mod common;",
        **extra,
    }
    boundary = rule("rust", ("tests/**",), ("tests/common/mod.rs",))
    index = index_for(files, boundary)
    assert not index.input_errors
    assert index.rust_packages["Cargo.toml"]["roots"] == (("test/wrapper", root),)
    sink = Sink()
    scan_rust(files, layer_sink=sink, manifest_index=index)
    assert not sink.errors
    refs = {(r.source, r.site.form, r.raw_operand): r.candidates for r in sink.refs}
    return files, boundary, refs


def test_rust_test_wrapper_forbidden_sibling():
    files, boundary, refs = _test_target({"tests/common/mod.rs": ""})
    assert refs == {
        ("tests/common/wrapper.rs", "rust-path", "../foo.rs"): (path_candidate("tests/foo.rs", files),),
        ("tests/foo.rs", "rust-mod", "common"): (path_candidate("tests/common/mod.rs", files),),
    }
    collector = LayerCollector([boundary], all_repo_paths=files)
    scan_rust(files, layer_sink=collector, manifest_index=index_for(files, boundary))
    measurement = collector.finish()
    edge = LayerKey("guard", "rust", "tests/foo.rs", "path", "tests/common/mod.rs")
    assert measurement.edges == {edge}
    finding, = evaluate_layers(measurement, frozenset())
    assert (finding.rule, finding.symbol) == ("goodfence-layer-forbidden", edge.canonical_json())


def test_rust_test_wrapper_ignores_stem_directory_decoy():
    files, _, refs = _test_target({"tests/common/mod.rs": "", "tests/foo/common.rs": ""})
    assert refs["tests/foo.rs", "rust-mod", "common"] == (path_candidate("tests/common/mod.rs", files),)


def test_rust_conventional_module_ignores_sibling_decoy():
    files, _, refs = _test_target({"tests/common/mod.rs": "", "tests/foo/common.rs": ""},
                                  root="tests/wrapper.rs", declaration="mod foo;")
    assert refs["tests/foo.rs", "rust-mod", "common"] == (path_candidate("tests/foo/common.rs", files),)


def test_rust_test_wrapper_missing_sibling_stays_unresolved():
    _, _, refs = _test_target({"tests/foo/common.rs": ""})
    assert refs["tests/foo.rs", "rust-mod", "common"] == (LOCAL_UNKNOWN_PATH,)


def test_rust_cfg_attr_same_file_keeps_both_child_directories():
    files, _, refs = _test_target({"tests/common/mod.rs": "", "tests/foo/common.rs": ""},
                                  root="tests/wrapper.rs", declaration='#[cfg_attr(unix, path = "foo.rs")] mod foo;')
    assert refs["tests/foo.rs", "rust-mod", "common"] == (
        path_candidate("tests/common/mod.rs", files), path_candidate("tests/foo/common.rs", files),
    )


def test_rust_test_wrapper_inline_and_ordinary_grandchildren():
    files, _, refs = _test_target({
        "tests/foo.rs": "mod inner { mod leaf; } mod child;",
        "tests/inner/leaf.rs": "",
        "tests/child.rs": "mod grandchild;",
        "tests/child/grandchild.rs": "",
        "tests/grandchild.rs": "",
    })
    assert refs["tests/foo.rs", "rust-mod", "leaf"] == (path_candidate("tests/inner/leaf.rs", files),)
    assert refs["tests/foo.rs", "rust-mod", "child"] == (path_candidate("tests/child.rs", files),)
    assert refs["tests/child.rs", "rust-mod", "grandchild"] == (path_candidate("tests/child/grandchild.rs", files),)


@pytest.mark.parametrize("root", ["lib.rs", "main.rs", "src/lib.rs"])
def test_rust_implicit_root_keeps_physical_leaf(root):
    leaf = "src/leaf.rs" if root.startswith("src/") else "leaf.rs"
    files = {root: "mod leaf; pub struct Item;", "src/unused.rs": "", leaf: "use crate::Item;"}
    if leaf != "leaf.rs":
        files["leaf.rs"] = ""
    graph = scan_rust(files)[3]["rust:root"]
    assert graph.edge_sites == {("leaf", "crate"): (leaf, 1)}
    assert _rust_module_info(files)[leaf] == [("rust:root", "leaf")]


def test_rust_virtual_workspace_preserves_implicit_crate():
    helper = "tools/helper/src/lib.rs"
    files = {
        "Cargo.toml": '[workspace]\nmembers=["crates/a"]',
        "crates/a/Cargo.toml": '[package]\nname="a"',
        "crates/a/src/lib.rs": "",
        helper: "#![allow(dead_code)]",
    }
    _, _, _, graphs, hits = scan_rust(files)
    assert sorted(graphs) == ["rust:crates/a", "rust:tools/helper"]
    assert _rust_module_info(files)[helper] == [("rust:tools/helper", "crate")]
    assert [hit.package for hit in hits] == ["rust:tools/helper"]


def test_rust_production_graph_path_module_uses_sibling_child():
    files = {
        "Cargo.toml": '[package]\nname="demo"\n[lib]\npath="src/lib.rs"',
        "src/lib.rs": "mod wrapper;",
        "src/wrapper.rs": 'pub struct Item; #[path = "../other.rs"] mod other;',
        "other.rs": "mod child;",
        "child.rs": "use crate::wrapper::Item;",
        "other/child.rs": "",
    }
    graph = scan_rust(files)[3]["rust:root"]
    assert graph.unresolved_edges == 0
    assert graph.edge_sites == {("wrapper::other::child", "wrapper"): ("child.rs", 1)}


def _check_module_paths(root, sources, host, expected, decoys):
    """Forbid every candidate, then check both the selected files and their production edges."""
    files = {
        "Cargo.toml": f'[package]\nname="demo"\n[lib]\npath="{root}"',
        **sources,
        **dict.fromkeys(decoys, ""),
    }
    edges = {}
    for i, (path, module) in enumerate(expected.items()):
        target = f"target{i}"
        files[root] += f" mod {target} {{ pub struct Item; }}"
        files[path] = f"use crate::{target}::Item;"
        edges[module, target] = (path, 1)
    boundary = rule("rust", (host,), (*expected, *decoys))
    index = index_for(files, boundary)
    assert not index.input_errors
    collector = LayerCollector([boundary], all_repo_paths=files)
    graph = scan_rust(files, layer_sink=collector, manifest_index=index)[3]["rust:root"]
    measurement = collector.finish()
    assert measurement.edges == {LayerKey("guard", "rust", host, "path", p) for p in expected}
    assert [f.rule for f in evaluate_layers(measurement, frozenset())] == ["goodfence-layer-forbidden"] * len(expected)
    assert graph.edge_sites == edges
    owners = _rust_module_info(files)
    assert all(owners[p] == [("rust:root", mid)] for p, mid in expected.items())
    assert all(not owners[p] for p in decoys)
    assert graph.unresolved_edges == 0


def test_rust_inline_path_in_ordinary_file_uses_physical_directory():
    sources = {
        "src/lib.rs": "mod outer;",
        "src/outer.rs": '#[path = "sub"] mod inner { mod leaf; #[path = "a.rs"] mod picked; }',
    }
    expected = {"src/sub/leaf.rs": "outer::inner::leaf", "src/sub/a.rs": "outer::inner::picked"}
    _check_module_paths("src/lib.rs", sources, "src/outer.rs", expected, ("src/outer/sub/leaf.rs", "src/outer/sub/a.rs"))


def test_rust_inline_parent_in_ordinary_file():
    sources = {
        "src/lib.rs": "mod sub { mod a; }",
        "src/sub/a.rs": '#[path = "../other"] mod inner { mod leaf; }',
    }
    _check_module_paths("src/lib.rs", sources, "src/sub/a.rs", {"src/other/leaf.rs": "sub::a::inner::leaf"},
                        ("src/sub/other/leaf.rs",))


def test_rust_inline_cfg_attr_keeps_physical_and_conventional_branches():
    sources = {
        "src/lib.rs": "mod outer;",
        "src/outer.rs": '#[cfg_attr(unix, path = "sub")] mod inner { mod leaf; }',
    }
    expected = dict.fromkeys(("src/sub/leaf.rs", "src/outer/inner/leaf.rs"), "outer::inner::leaf")
    _check_module_paths("src/lib.rs", sources, "src/outer.rs", expected, ("src/outer/sub/leaf.rs", "src/inner/leaf.rs"))


@pytest.mark.parametrize(("root", "operand", "leaf"), [
    ("lib.rs", ".", "leaf.rs"),
    ("sub/lib.rs", "..", "leaf.rs"),
    ("src/lib.rs", "", "src/leaf.rs"),
])
def test_rust_inline_current_or_root_directory(root, operand, leaf):
    sources = {root: f'#[path = "{operand}"] mod inner {{ mod leaf; }}'}
    _check_module_paths(root, sources, root, {leaf: "inner::leaf"}, ("inner/leaf.rs", "src/inner/leaf.rs"))


@pytest.mark.parametrize("name", ["lib", "main"])
def test_rust_nonroot_lib_and_main_have_stem_directories(name):
    host = f"src/ns/{name}.rs"
    sources = {"src/lib.rs": f"mod ns {{ mod {name}; }}", host: "mod child;"}
    expected = {f"src/ns/{name}/child.rs": f"ns::{name}::child"}
    _check_module_paths("src/lib.rs", sources, host, expected, ("src/ns/child.rs",))


@pytest.mark.parametrize("attr", [r'path = "\x66oo.rs"', 'r#path = "foo.rs"', 'cfg_attr(unix, path = "foo.rs")'])
def test_rust_path_literal_selects_physical_file(attr):
    root = "src/lib.rs"
    _check_module_paths(root, {root: f"#[{attr}] mod picked;"}, root, {"src/foo.rs": "picked"}, ("foo.rs",))


@pytest.mark.parametrize("inline", [False, True])
def test_rust_first_unconditional_path_shadows_later_cfg_attr(inline):
    root = "src/lib.rs"
    if inline:
        source = '#[path="real"] #[cfg_attr(flag, path="decoy")] mod inner { mod picked; }'
        expected = {"src/real/picked.rs": "inner::picked"}
        decoys = ("src/decoy/picked.rs", "src/inner/picked.rs")
    else:
        source = '#[path="real.rs"] #[cfg_attr(flag, path="decoy.rs")] mod picked;'
        expected = {"src/real.rs": "picked"}
        decoys = ("src/decoy.rs", "src/picked.rs")
    _check_module_paths(root, {root: source}, root, expected, decoys)


def test_rust_earlier_conditional_path_keeps_unconditional_fallback():
    root = "src/lib.rs"
    source = '#[cfg_attr(flag, path="a.rs")] #[path="b.rs"] mod picked;'
    expected = {"src/a.rs": "picked", "src/b.rs": "picked"}
    _check_module_paths(root, {root: source}, root, expected, ("src/picked.rs",))


@pytest.mark.parametrize("child", ["", "mod child;"])
def test_rust_escaped_inline_body_resolves_crate_but_cannot_load_child(child):
    root = "src/lib.rs"
    files = {
        "Cargo.toml": '[package]\nname="demo"',
        root: 'mod secret; #[path="../../outside"] mod inner {\n'
              'pub fn f() { let _ = crate::secret::X; } ' + child + ' }',
        "src/secret.rs": "pub const X: u8 = 1;",
        "src/child.rs": "",
    }
    graph = scan_rust(files)[3]["rust:root"]
    assert graph.edge_sites == {("inner", "secret"): (root, 2)}
    assert graph.unresolved_edges == int(bool(child))
    assert not _rust_module_info(files)["src/child.rs"]


def test_rust_escaped_inline_nested_super_keeps_logical_depth():
    files = {
        "Cargo.toml": '[package]\nname="demo"',
        "src/lib.rs": "mod wrap; mod sibling;",
        "src/wrap.rs": 'mod sibling; #[path="../../outside"] mod inner {\n'
                       'mod nested { use super::super::sibling::X; } }',
        "src/wrap/sibling.rs": "pub struct X;",
        "src/sibling.rs": "",
    }
    sink = Sink()
    boundary = rule("rust", ("src/wrap.rs",))
    graph = scan_rust(files, layer_sink=sink, manifest_index=index_for(files, boundary))[3]["rust:root"]
    [ref] = [ref for ref in sink.refs if ref.site.form == "rust-use"]
    assert ref.candidates == (path_candidate("src/wrap/sibling.rs", files),)
    assert graph.edge_sites == {("wrap::inner::nested", "wrap::sibling"): ("src/wrap.rs", 2)}
    assert graph.unresolved_edges == 0


@pytest.mark.parametrize(("declaration", "operands"), [
    ('#[path = ""] mod foo;', [""]),
    ('#[path = "ghost.rs"] mod foo;', ["ghost.rs"]),
    ('#[path = "../../ghost.rs"] mod foo;', ["../../ghost.rs"]),
    ('#[path = "../../outside"] mod inner { mod foo; #[path = "foo.rs"] mod picked; }', ["foo", "foo.rs"]),
])
@pytest.mark.parametrize("layout", ["", '\n[lib]\npath="src/lib.rs"'])
def test_rust_invalid_module_paths_cannot_bind_decoys(declaration, operands, layout):
    root = "src/lib.rs"
    files = {
        "Cargo.toml": '[package]\nname="demo"' + layout,
        root: declaration,
        "src/foo.rs": "",
        "foo.rs": "",
        "ghost.rs": "",
    }
    sink = Sink()
    graph = scan_rust(files, layer_sink=sink, manifest_index=index_for(files, rule("rust", (root,))))[3]["rust:root"]
    assert [ref.raw_operand for ref in sink.refs] == operands
    assert all([c.kind for c in ref.candidates] == ["unresolved"] for ref in sink.refs)
    assert graph.nodes == ("crate",)
    assert graph.unresolved_edges == 1


def test_rust_cfg_attr_same_file_production_keeps_both_child_bases():
    sources = {
        "src/lib.rs": '#[cfg_attr(unix, path = "foo.rs")] mod foo;',
        "src/foo.rs": "mod child;",
    }
    expected = dict.fromkeys(("src/child.rs", "src/foo/child.rs"), "foo::child")
    _check_module_paths("src/lib.rs", sources, "src/foo.rs", expected, ("child.rs",))


def test_rust_cfg_attr_predicate_is_not_a_path_override():
    root = "src/lib.rs"
    sources = {root: '#[cfg_attr(path = "decoy.rs", allow(dead_code))] mod foo;'}
    _check_module_paths(root, sources, root, {"src/foo.rs": "foo"}, ("src/decoy.rs",))


def test_rust_conditional_mounts_keep_each_physical_child_and_edge():
    files = {
        "Cargo.toml": '[package]\nname="demo"',
        "src/lib.rs": '#[cfg_attr(unix, path = "other/foo.rs")] mod foo; mod left {} mod right {}',
        "src/foo.rs": "mod child;",
        "src/other/foo.rs": "mod child;",
        "src/foo/child.rs": "use crate::left;",
        "src/other/child.rs": "use crate::right;",
    }
    sink = Sink()
    hosts = ("src/foo.rs", "src/other/foo.rs")
    graph = scan_rust(files, layer_sink=sink, manifest_index=index_for(files, rule("rust", hosts)))[3]["rust:root"]
    assert {ref.source: [c.target for c in ref.candidates] for ref in sink.refs} == {
        "src/foo.rs": ["src/foo/child.rs"],
        "src/other/foo.rs": ["src/other/child.rs"],
    }
    assert graph.edge_sites == {
        ("foo::child", "left"): ("src/foo/child.rs", 1),
        ("foo::child", "right"): ("src/other/child.rs", 1),
    }
    owners = _rust_module_info(files)
    assert owners["src/foo/child.rs"] == owners["src/other/child.rs"] == [("rust:root", "foo::child")]


def test_rust_cycle_retains_physical_dependency_without_recursive_mount():
    files = {
        "Cargo.toml": '[package]\nname="demo"',
        "src/lib.rs": "mod a;",
        "src/a.rs": '#[path = "lib.rs"] mod again;',
    }
    sink = Sink()
    graph = scan_rust(files, layer_sink=sink, manifest_index=index_for(files, rule("rust")))[3]["rust:root"]
    assert graph.unresolved_edges == 1
    assert graph.nodes == ("a", "crate")
    assert {(r.source, r.candidates[0].target) for r in sink.refs} == {
        ("src/lib.rs", "src/a.rs"), ("src/a.rs", "src/lib.rs"),
    }


def test_rust_cfg_alternatives_are_merged_at_physical_import():
    files = {
        "Cargo.toml": '[package]\nname="demo"\nautobins=false\nbuild=false',
        "src/lib.rs": '#[cfg(unix)] #[path = "a.rs"] mod selected;\n'
                      '#[cfg(windows)] #[path = "b.rs"] mod selected;\n'
                      'pub use crate::selected::Item;',
        "src/a.rs": "", "src/b.rs": "", "src/main.rs": "", "build.rs": "",
    }
    index = index_for(files, rule("rust"))
    assert index.rust_packages["Cargo.toml"]["roots"] == (("lib", "src/lib.rs"),)
    sink = Sink()
    scan_rust(files, layer_sink=sink, manifest_index=index)
    [ref] = [ref for ref in sink.refs if ref.site.form == "rust-use"]
    assert {c.target for c in ref.candidates} == {"src/a.rs", "src/b.rs"}


@pytest.mark.parametrize("package_table", ["package", "project"])
def test_rust_cargo_compatibility_tables_and_outside_path(package_table):
    files = {
        "core/Cargo.toml": f"""[{package_table}]
name = "client"
[dependencies]
wgpu = {{path = "../../outside-wgpu"}}
[build_dependencies]
builder = {{path = "../builder"}}
[dev_dependencies]
devonly = "1"
[target.'cfg(unix)'.build_dependencies]
target_builder = "1"
[target.'cfg(unix)'.dev_dependencies]
target_dev = "1"
""",
        "builder/Cargo.toml": '[project]\nname = "builder"',
    }
    index = index_for(files, rule("rust"))
    assert not index.input_errors
    sink = Sink()
    scan_rust(files, layer_sink=sink, manifest_index=index)
    refs = {ref.raw_operand: ref for ref in sink.refs}
    assert refs["wgpu"].candidates[0].owner_kind == "unresolved"
    assert refs["builder"].candidates[0].target == "builder/Cargo.toml"
    assert refs["builder"].site.line == 6
    assert {alias for alias, ref in refs.items() if ref.is_dev} == {"devonly", "target_dev"}
    assert {alias for alias, ref in refs.items() if ref.is_build} == {"builder", "target_builder"}
    assert {alias for alias, ref in refs.items() if ref.target_scope == "cfg(unix)"} == {"target_builder", "target_dev"}


@pytest.mark.parametrize("qualifier", ["", "std::", "core::", "::std::", "::core::"])
def test_rust_include_qualifiers_are_physical_and_local_enum_uses_are_resolved(qualifier):
    prefix = qualifier + "\n    " if qualifier else ""
    files = {
        "Cargo.toml": '[package]\nname = "demo"',
        "src/lib.rs": 'use E::Variant;\nenum E { Variant }\n'
                      'mod inner { use E::Variant; enum E { Variant } }\n'
                      'use Unknown::Variant;\nuse ::E::Variant;\n'
                      f'{prefix}include!("../shared.rs");\nother::include!("ignore.rs");',
        "shared.rs": "",
    }
    sink = Sink()
    scan_rust(files, layer_sink=sink, manifest_index=index_for(files, rule("rust")))
    expected = [("Unknown::Variant", ""), ("::E::Variant", "")]
    if qualifier:
        expected.append((qualifier + "include", qualifier.strip(":")))
    expected.append(("../shared.rs", "shared.rs"))
    assert [(ref.raw_operand, ref.candidates[0].target) for ref in sink.refs] == expected
    ref = sink.refs[-1]
    assert ref.site.form == "rust-include" and ref.site.line == 6 + int(bool(qualifier))
    assert files["src/lib.rs"][ref.site.offset:].startswith("include!")


def test_rust_block_types_are_lexical_and_cargo_dependency_is_still_recorded():
    files = {
        "Cargo.toml": '[package]\nname = "demo"\n[dependencies]\nwgpu = "1"',
        "src/lib.rs": """fn local() {
    use Local::V;
    { use Local::V; use S as Struct; use T as Trait; use Alias as Type; }
    enum Local { V }
    struct S;
    trait T {}
    type Alias = S;
    #[cfg(disabled)]
    enum wgpu { V }
    use wgpu::Thing;
}
fn sibling() { use Local::V; }
""",
    }
    sink = Sink()
    scan_rust(files, layer_sink=sink, manifest_index=index_for(files, rule("rust", externals=("wgpu",))))
    assert [(ref.site.file, ref.site.line, ref.raw_operand, ref.candidates[0].kind) for ref in sink.refs] == [
        ("Cargo.toml", 4, "wgpu", "external"), ("src/lib.rs", 12, "Local::V", "unresolved"),
    ]


def test_rust_precise_captures_preserve_function_body_paths():
    files = {
        "Cargo.toml": '[package]\nname = "demo"\nversion = "0.1.0"\nedition = "2024"',
        "src/lib.rs": "pub mod shared; pub mod caller;",
        "src/shared.rs": "pub fn value() -> u8 { 7 }",
        "src/caller.rs": """pub struct T;
pub fn get<T>() -> impl Copy + use<T> { crate::shared::value() }
pub fn text<'a>(x: &'a str) -> impl core::fmt::Display + use<'a> { x }
""",
    }
    sink = Sink()
    scan_rust(files, layer_sink=sink, manifest_index=index_for(files, rule("rust", ("src/caller.rs",))))
    assert [(ref.raw_operand, ref.candidates[0].kind, ref.candidates[0].target) for ref in sink.refs] == [
        ("crate::shared::value", "path", "src/shared.rs"), ("core::fmt::Display", "external", "core"),
    ]


def test_rust_qualified_prelude_paths_and_attributes():
    files = {
        "Cargo.toml": '[package]\nname = "demo"\nversion = "0.1.0"\nedition = "2021"',
        "src/lib.rs": "pub mod shared; pub mod caller;",
        "src/shared.rs": "",
        "src/caller.rs": """#![cfg_attr(any(), crate::shared::inner)]
#[allow(dead_code)]
#[derive(Debug)]
struct Plain;
#[derive(std::fmt::Debug)]
pub struct Derived;
#[cfg(any())]
#[crate::shared::outer]
struct Conditional;
pub fn text() -> std::string::String { ::std::string::String::from("hi") }
""",
    }
    sink = Sink()
    boundary = rule("rust", ("src/caller.rs",), ("src/shared.rs",), externals=("std",))
    scan_rust(files, layer_sink=sink, manifest_index=index_for(files, boundary))
    assert [(ref.raw_operand, ref.candidates[0].target) for ref in sink.refs] == [
        ("crate::shared::inner", "src/shared.rs"), ("std::fmt::Debug", "std"),
        ("crate::shared::outer", "src/shared.rs"), ("std::string::String", "std"), ("::std::string::String::from", "std"),
    ]


@pytest.mark.parametrize("include", ["r#include", "r#std::include", "::r#std::r#include"])
def test_rust_raw_identifiers_keep_include_and_path_targets(include):
    files = {
        "Cargo.toml": '[package]\nname = "demo"\nversion = "0.1.0"\nedition = "2021"',
        "src/lib.rs": "pub mod caller;",
        "src/caller.rs": f'{include}!("included.rs");\n#[r#path = "selected.rs"] pub mod picked;',
        "src/included.rs": "pub const VALUE: u8 = 4;",
        "src/selected.rs": "pub struct Selected;",
        "src/caller/picked.rs": "pub struct Default;",
    }
    sink = Sink()
    scan_rust(files, layer_sink=sink, manifest_index=index_for(files, rule("rust", ("src/caller.rs",))))
    assert [(ref.site.form, ref.candidates[0].target) for ref in sink.refs if ref.site.form != "rust-use"] == [
        ("rust-include", "src/included.rs"), ("rust-path", "src/selected.rs"),
    ]


@pytest.mark.parametrize(("dependency", "binding"), [
    ('my_shared = {path = "../shared"}', "shared_lib"),
    ('renamed = {package = "my_shared", path = "../shared"}', "renamed"),
])
def test_rust_path_dependencies_respect_library_names_and_renames(dependency, binding):
    files = {
        "caller/Cargo.toml": '[package]\nname = "caller"\nversion = "0.1.0"\nedition = "2021"\n'
                             f'[dependencies]\n{dependency}\n',
        "shared/Cargo.toml": '[package]\nname = "my_shared"\nversion = "0.1.0"\nedition = "2021"\n'
                             '[lib]\nname = "shared_lib"\n',
        "caller/src/lib.rs": f"pub use {binding}::value;",
        "shared/src/lib.rs": "pub fn value() -> u8 { 7 }",
    }
    sink = Sink()
    scan_rust(files, layer_sink=sink, manifest_index=index_for(files, rule("rust", ("caller/**",))))
    [ref] = sink.refs
    assert ref.site.form == "cargo-dep" and ref.candidates[0].target == "shared/Cargo.toml"


def test_rust_macro_rules_metavariables_and_concrete_paths():
    files = {
        "Cargo.toml": '[package]\nname = "demo"\nversion = "0.1.0"\nedition = "2021"',
        "src/lib.rs": "pub mod caller; pub mod shared;",
        "src/shared.rs": "pub struct Item;",
        "src/caller.rs": """pub mod local { pub struct Item; }
macro_rules! bind {
    ($m:ident) => {
        pub use $m::Item;
        pub fn value() -> crate::shared::Item { crate::shared::Item }
    };
}
bind!(local);
""",
    }
    sink = Sink()
    scan_rust(files, layer_sink=sink, manifest_index=index_for(files, rule("rust", ("src/caller.rs",))))
    assert [(ref.raw_operand, ref.candidates[0].target) for ref in sink.refs] == [
        ("crate::shared::Item", "src/shared.rs"), ("crate::shared::Item", "src/shared.rs"),
    ]


def scan_r7(source, files=None, library="pub mod app; pub mod shared;"):
    files = {
        "Cargo.toml": '[package]\nname = "demo"\nversion = "0.1.0"\nedition = "2021"',
        "src/lib.rs": library,
        "src/shared.rs": "pub struct Item; pub fn value() -> u8 { 7 }",
        "src/app.rs": source,
        **(files or {}),
    }
    sink = Sink()
    scan_rust(files, layer_sink=sink, manifest_index=index_for(files, rule("rust", ("src/app.rs",))))
    assert not sink.errors
    return [(ref.site.form, ref.candidates[0].kind, ref.candidates[0].target) for ref in sink.refs]


@pytest.mark.parametrize("body", [
    "pub fn value() -> u8 { $crate::shared::value() }",
    "pub use $crate::shared::Item;",
    "pub use $crate::{shared::Item};",
])
@pytest.mark.parametrize("attribute", ["", "#[macro_export] "])
def test_rust_r7_hygienic_crate_paths(body, attribute):
    source = f"{attribute}macro_rules! bind {{ () => {{ {body} }}; }} bind!();"
    assert scan_r7(source) == [("rust-use", "path", "src/shared.rs")]


@pytest.mark.parametrize("name", ["std", "core", "alloc", "proc_macro"])
def test_rust_r7_local_prelude_aliases(name):
    refs = scan_r7(f"use crate::shared as {name}; pub fn value() -> u8 {{ {name}::value() }}")
    assert refs == [("rust-use", "path", "src/shared.rs")] * 2


def test_rust_r7_imported_module_named_core():
    source = "use crate::core; pub fn value() -> u8 { core::value() }"
    files = {"src/core.rs": "pub fn value() -> u8 { 7 }"}
    refs = scan_r7(source, files, "pub mod app; pub mod core;")
    assert refs == [("rust-use", "path", "src/core.rs")] * 2


def test_rust_r7_block_alias_and_local_module_keep_absolute_prelude():
    source = """pub mod core { pub fn value() -> u8 { 2 } }
pub fn value() -> u8 {
    let _ = ::std::string::String::new();
    { use crate::shared as std; let _ = std::value(); }
    let _ = std::string::String::new();
    core::value()
}"""
    assert scan_r7(source) == [
        ("rust-use", "external", "std"),
        ("rust-use", "path", "src/shared.rs"),
        ("rust-use", "path", "src/shared.rs"),
        ("rust-use", "external", "std"),
    ]


def test_rust_r7_inline_module_path():
    source = "use crate::util::hidden::value; pub fn demo() -> u8 { value() + crate::util::hidden::value() }"
    library = '#[path = "selected"] pub mod util { pub mod hidden; } pub mod app;'
    refs = scan_r7(source, {"src/selected/hidden.rs": "pub fn value() -> u8 { 7 }"}, library)
    assert refs == [("rust-use", "path", "src/selected/hidden.rs")] * 2


@pytest.mark.parametrize("prefix", [
    "std::prelude::v1::include", "core::prelude::v1::include",
    "::r#core::prelude::rust_2021::r#include", "include",
])
def test_rust_r7_prelude_includes_and_trailing_comma(prefix):
    refs = scan_r7(f'{prefix}!("included.rs",);', {"src/included.rs": "pub const VALUE: u8 = 4;"})
    expected = [("rust-include", "path", "src/included.rs")]
    if "::" in prefix:
        expected.insert(0, ("rust-use", "external", "core" if "core" in prefix else "std"))
    assert refs == expected


def test_rust_r7_macro_matchers_and_metavariables():
    source = """pub struct Foo;
macro_rules! make {
    (use $x:ident) => { pub fn value() -> u8 { crate::shared::value() } };
    ($f:expr, $m:ident) => { include!($f); mod $m; pub use $m::Item; };
}
make!(use Foo);
pub const LABEL: &str = stringify!(use unknown::Item; mod unknown;);
macro_rules! with_helper { () => { mod helper; }; }
with_helper!();
"""
    refs = scan_r7(source, {"src/app/helper.rs": "pub struct Helper;"})
    assert refs == [("rust-use", "path", "src/shared.rs"), ("rust-mod", "path", "src/app/helper.rs")]


def test_rust_r7_extern_crate_self_alias():
    refs = scan_r7("extern crate self as demo; pub use demo::shared::Item;")
    assert refs == [("rust-use", "path", "src/shared.rs")]


def test_rust_r8_metavariable_use_prefix_and_cfg_std_alias():
    source = """macro_rules! reexport {
    ($x:ident, $a:ident) => {
        pub use crate::shared::$x;
        pub use $crate::shared::$x;
        pub use crate::shared::Item as $a;
    };
}
#[cfg(feature = "compat")]
use crate::shared as std;
pub fn id() -> u32 { std::process::id() }
"""
    refs = scan_r7(source)
    assert refs[:3] == [("rust-use", "path", "src/shared.rs")] * 3
    files = {
        "Cargo.toml": '[package]\nname = "demo"\nversion = "0.1.0"\nedition = "2021"\n',
        "src/lib.rs": "pub mod shared; pub mod app;",
        "src/shared.rs": "pub mod process { pub fn id() -> u32 { 0 } }",
        "src/app.rs": '#[cfg(feature = "compat")]\nuse crate::shared as std;\npub fn id() -> u32 { std::process::id() }\n',
    }
    sink = Sink()
    scan_rust(files, layer_sink=sink, manifest_index=index_for(files, rule("rust", ("src/app.rs",), externals=("std",))))
    std_ref = [r for r in sink.refs if r.source == "src/app.rs" and r.site.line == 3]
    assert len(std_ref) == 1
    assert {(c.kind, c.target) for c in std_ref[0].candidates} == {
        ("path", "src/shared.rs"), ("external", "std"),
    }


def test_rust_r9_absolute_macro_metavar_aliases_and_cfg_attr():
    files = {
        "Cargo.toml": '[package]\nname = "demo"\nversion = "0.1.0"\nedition = "2021"\n',
        "src/lib.rs": "pub mod shared; pub mod inner; pub mod app;",
        "src/shared.rs": "pub mod process { pub fn id() -> u32 { 0 } }",
        "src/inner.rs": "pub mod std { pub fn item() {} }",
        "src/app.rs": """macro_rules! m {
    ($m:ident, $std:ident, $x:ident) => {
        use ::$m::Item;
        use crate::shared as $std;
        use crate::inner::std::$x;
        let _ = std::process::id();
    };
}
""",
    }
    sink = Sink()
    scan_rust(files, layer_sink=sink, manifest_index=index_for(files, rule("rust", ("src/app.rs",), externals=("std",))))
    by_line = {r.site.line: {(c.kind, c.target) for c in r.candidates} for r in sink.refs if r.source == "src/app.rs"}
    assert by_line[6] == {("external", "std")}
    files["src/app.rs"] = '#[cfg_attr(feature = "a", allow(unused_imports))]\nuse crate::shared as std;\npub fn always_local() -> u32 { std::process::id() }\n'
    sink_allow = Sink()
    scan_rust(files, layer_sink=sink_allow, manifest_index=index_for(files, rule("rust", ("src/app.rs",), externals=("std",))))
    allow_ref = [r for r in sink_allow.refs if r.source == "src/app.rs" and r.site.line == 3]
    assert len(allow_ref) == 1
    assert {(c.kind, c.target) for c in allow_ref[0].candidates} == {("path", "src/shared.rs")}
    files["src/app.rs"] = '#[cfg_attr(feature = "a", cfg(unix))]\nuse crate::shared as std;\npub fn cond() -> u32 { std::process::id() }\n'
    sink2 = Sink()
    scan_rust(files, layer_sink=sink2, manifest_index=index_for(files, rule("rust", ("src/app.rs",), externals=("std",))))
    std_ref = [r for r in sink2.refs if r.source == "src/app.rs" and r.site.line == 3]
    assert len(std_ref) == 1
    assert {(c.kind, c.target) for c in std_ref[0].candidates} == {
        ("path", "src/shared.rs"), ("external", "std"),
    }


def test_rust_cfg_attr_deep_nesting_and_predicate_exclusion():
    src = """#[cfg_attr(a, cfg_attr(b, cfg_attr(c, allow(dead_code))))]
#[cfg_attr(allow, doc = "x")]
#[cfg_attr(allow(dead_code), doc = "y")]
#[cfg_attr(unix, cfg_attr(allow(dead_code), doc = "z"))]
pub fn f() {}
"""
    hits = scan_rust({"src/lib.rs": src})[4]
    assert [(h.line, h.kind, h.lint) for h in hits] == [(1, "#[allow]", "dead_code")]


def test_rust_macro_braces_never_strip_cfg_test_suppressions():
    src = """m!{
    #[cfg(test)]
    mod p {
        #[allow(dead_code)]
        fn inside_macro() {}
    }
}
macro_rules! g {
    () => {
        #[cfg(test)]
        mod q {
            #[allow(unused_variables)]
            fn inside_macro_rules() {}
        }
    };
}
#[cfg(test)]
mod real_tests {
    #[allow(dead_code)]
    fn stripped() {}
}
"""
    hits = scan_rust({"src/lib.rs": src})[4]
    assert [(h.line, h.kind, h.lint) for h in hits] == [
        (4, "#[allow]", "dead_code"),
        (12, "#[allow]", "unused_variables"),
    ]


def test_rust_include_literal_nonliteral_and_unowned_crate_user():
    files = {
        "Cargo.toml": '[package]\nname = "demo"\n',
        "src/lib.rs": 'pub mod secret;\ninclude!("included.rs");\ninclude!(concat!(env!("OUT_DIR"), "/x.rs"));\n',
        "src/secret.rs": "pub const X: u8 = 1;\n",
        "src/included.rs": "use crate::secret::X;\n",
    }
    boundary = rule("rust", ("src/**",), ("src/included.rs", "src/secret.rs"))
    collector = LayerCollector([boundary], all_repo_paths=files)
    scan_rust(files, layer_sink=collector, manifest_index=index_for(files, boundary))
    findings = evaluate_layers(collector.finish(), frozenset())
    assert {(f.rule, f.file) for f in findings} == {
        ("goodfence-layer-forbidden", "src/lib.rs"),
        ("goodfence-layer-unresolved", "src/lib.rs"),
        ("goodfence-layer-unresolved", "src/included.rs"),
    }


def test_rust_malformed_unicode_escapes_never_crash_and_fail_closed():
    files = {
        "Cargo.toml": '[package]\nname = "demo"\n',
        "src/lib.rs": (
            '#[path = "\\u{100000000}"]\nmod m;\n'
            'include!("\\u{100000000}");\n'
            'include!("\\u{110000}");\n'
            'include!("\\u{____}");\n'
        ),
    }
    boundary = rule("rust", ("src/**",), ("src/secret.rs",))
    collector = LayerCollector([boundary], all_repo_paths=files)
    scan_rust(files, layer_sink=collector, manifest_index=index_for(files, boundary))
    findings = evaluate_layers(collector.finish(), frozenset())
    assert [(f.rule, f.file, f.line) for f in findings] == [
        ("goodfence-layer-unresolved", "src/lib.rs", 2),
        ("goodfence-layer-unresolved", "src/lib.rs", 3),
        ("goodfence-layer-unresolved", "src/lib.rs", 4),
        ("goodfence-layer-unresolved", "src/lib.rs", 5),
    ]
