from __future__ import annotations

import pytest

from goodfence.langs.rust import scan_rust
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
