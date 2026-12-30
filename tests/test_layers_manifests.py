from __future__ import annotations

import json

import pytest

from goodfence.langs._manifests import ancestors, build_manifest_index, snapshot_paths
from goodfence.model import LayerRule


class Sink:
    def __init__(self):
        self.refs = []
        self.errors = []
        self.sources = set()
        self.owners = set()

    def record(self, ref):
        self.refs.append(ref)

    def record_error(self, error):
        self.errors.append(error)

    def note_source(self, lang, path):
        self.sources.add((lang, path))

    def note_owner(self, lang, kind, owner):
        self.owners.add((lang, kind, owner))


def rule(lang, sources=("**",), targets=(), *, externals=(), dev=True):
    return LayerRule("guard", (lang,), sources, targets, externals, (), dev, "Keep the boundary.")


def index_for(files, *rules, extra=()):
    raw = {path: value.encode() if isinstance(value, str) else value for path, value in files.items()}
    return build_manifest_index((*files, *extra), raw.__getitem__, rules)


def test_cargo_dependency_sites_and_inherited_rename():
    workspace = """
[workspace]
members = ["crates/*"]
[workspace.dependencies]
binding = { package = "widget", path = "crates/target" }
"""
    member = '''dependencies = { 'binding' = { workspace = true }, one = "1" }
target.'cfg(windows)'.build-dependencies."an-alias".version = "1"
[package]
name = "caller"
description = """text
[dependencies.fake]
"""
[target.'cfg(unix)'.dependencies."other"]
version = "2"
'''
    files = {"Cargo.toml": workspace, "crates/member/Cargo.toml": member,
             "crates/target/Cargo.toml": '[package]\nname = "widget"\n'}
    index = index_for(files, rule("rust"))
    assert not index.input_errors
    assert set(index.rust_packages) == {"crates/member/Cargo.toml", "crates/target/Cargo.toml"}
    deps = {row.alias: row for row in index.rust_packages["crates/member/Cargo.toml"]["dependencies"]}
    assert deps["binding"].endpoints == (("path", "crates/target/Cargo.toml"),)
    for name, spelling in {"binding": "'binding'", "one": "one", "an-alias": '"an-alias"', "other": '"other"'}.items():
        offset = member.index(spelling)
        assert (deps[name].offset, deps[name].line) == (offset, member.count("\n", 0, offset) + 1)
    assert deps["an-alias"].table == ("target", "cfg(windows)", "build-dependencies")
    assert index.file_reads == {path: len(source.encode()) for path, source in files.items()}


def test_cargo_dotted_member_sites_and_explicit_workspace():
    files = {
        "ws/Cargo.toml": '[workspace]\n[workspace.dependencies]\n"widget-bind" = { package="widget", path="widget" }',
        "ws/widget/Cargo.toml": '[package]\nname="widget"',
        "client/Cargo.toml": '''dependencies."widget-bind".workspace = true
dependencies.other.version = "1"
dependencies.other.optional = true
[package]
name = "client"
workspace = "../ws"
''',
    }
    index = index_for(files, rule("rust"))
    assert not index.input_errors
    rows = {row.alias: row for row in index.rust_packages["client/Cargo.toml"]["dependencies"]}
    assert rows["widget-bind"].endpoints == (("path", "ws/widget/Cargo.toml"),)
    assert (rows["widget-bind"].line, rows["widget-bind"].offset) == (1, len("dependencies."))
    assert rows["other"].line == 2


def test_jsonc_strings_trailing_commas_and_relative_inheritance():
    files = {
        "settings/tsconfig.json": '''{
          "compilerOptions": {"baseUrl": "../src", "paths": {
            "@/*": ["./*",], "https://comment/*": ["./folder/*not-comment*/x",],
          },}, // a comment
        }''',
        "app/tsconfig.json": '{"extends":"../settings/tsconfig","compilerOptions":{"baseUrl":"."}}',
        "app/jsconfig.json": "invalid and unused",
        "app/source.ts": "",
    }
    index = index_for(files, rule("jsts"))
    assert not index.input_errors
    ts = index.jsts_tsconfigs["app/tsconfig.json"]
    assert ts["base_url"] == "app"
    assert ts["paths_base"] == "src"
    assert ts["paths"]["https://comment/*"] == ("./folder/*not-comment*/x",)
    assert "app/jsconfig.json" not in index.file_reads


@pytest.mark.parametrize(
    "yaml",
    [
        "packages: # list\n  - 'modules/*'\n  - \"!modules/no\"  # omit\n",
        "packages: ['modules/*', '!modules/no',]\n",
    ],
)
def test_workspace_npm_and_pnpm_union(yaml):
    files = {"package.json": '{"workspaces":{"packages":["npm/*"]}}',
             "pnpm-workspace.yaml": yaml, "modules/yes/package.json": '{"name":"same"}',
             "modules/no/package.json": '{"name":"not-present"}', "npm/a/package.json": '{"name":"same"}'}
    index = index_for(files, rule("jsts"), extra=("vendor/private/x.ts",))
    assert not index.input_errors
    assert index.jsts_workspaces == {"same": ("modules/yes", "npm/a")}
    assert "vendor/private/x.ts" in snapshot_paths(index, files)
    assert "vendor/private/x.ts" not in index.file_reads


@pytest.mark.parametrize("exception", [OSError("message"), ValueError("message")])
def test_strict_metadata_read_error(exception):
    def read(_):
        raise exception

    index = build_manifest_index(("Cargo.toml",), read, (rule("rust"),))
    [error] = index.input_errors
    assert (error.rule_id, error.lang, error.input_path, error.cause) == ("", "rust", "Cargo.toml", "manifest-read")


@pytest.mark.parametrize(
    ("path", "raw", "cause"),
    [
        ("tsconfig.json", b"\xff", "manifest-decode"),
        ("tsconfig.json", b'{"compilerOptions":{},"compilerOptions":{}}', "manifest-duplicate-key"),
        ("tsconfig.json", b"{,}", "manifest-syntax"),
        ("tsconfig.json", b"{ /* comment */ , }", "manifest-syntax"),
        ("tsconfig.json", b'{"a":[ /* comment */ , ]}', "manifest-syntax"),
        ("tsconfig.json", b'{"extends":"./missing"}', "tsconfig-extends-missing"),
        ("tsconfig.json", b'{"extends":"./nested.json"}', "tsconfig-extends-cycle"),
        ("tsconfig.json", b" " * ((1 << 20) + 1), "manifest-byte-cap"),
        ("tsconfig.json", b'{"x":' + b"[" * 64 + b"0" + b"]" * 64 + b"}", "manifest-depth-cap"),
        ("package.json", b'{"workspaces":[],}', "manifest-syntax"),
    ],
)
def test_manifest_integrity(path, raw, cause):
    index = index_for({path: raw, "nested.json": '{"extends":"./tsconfig.json"}', "entry.ts": ""}, rule("jsts"))
    assert any(error.input_path == path and error.cause == cause for error in index.input_errors)
    assert index.file_reads[path] == len(raw)


def test_extends_cap_counts_cached_hops():
    files = {"tsconfig.json": '{"extends":"./chain/0"}', "entry.ts": ""}
    files.update({f"chain/{n}.json": f'{{"extends":"./{n + 1}"}}' for n in range(8)})
    files["chain/8.json"] = "{}"
    index = index_for(files, rule("jsts"))
    assert {err.cause for err in index.input_errors} == {"tsconfig-extends-cap"}


def test_cargo_patch_applicability_depends_on_source():
    files = {
        "Cargo.toml": '''[package]
name = "consumer"
[dependencies]
registry_name = { package = "provider", version = "1" }
git_name = { package = "provider", git = "https://example.invalid/provider" }
[patch.crates-io]
provider = { path = "local" }
''',
        "local/Cargo.toml": '[package]\nname = "provider"',
    }
    index = index_for(files, rule("rust"))
    assert not index.input_errors
    rows = {row.alias: row.endpoints for row in index.rust_packages["Cargo.toml"]["dependencies"]}
    assert rows == {
        "registry_name": (("external", "provider"), ("path", "local/Cargo.toml")),
        "git_name": (("external", "provider"),),
    }


@pytest.mark.parametrize("source,cause", [
    ('[package]\nname="client"\nbuild=123', "cargo-target"),
    ('[package]\nname=123\nautobins=false', "cargo-package"),
    ('[project]\nname=123', "cargo-package"),
])
def test_cargo_invalid_target_and_identity_are_input_errors(source, cause):
    files = {"Cargo.toml": source, "src/lib.rs": ""}
    index = index_for(files, rule("rust"))
    [error] = index.input_errors
    assert (error.input_path, error.cause) == ("Cargo.toml", cause)
    assert not index.rust_packages


def test_cargo_prefers_modern_dependency_tables_and_package_metadata():
    data = """[package]
name = "modern"
[project]
description = "ignored by Cargo"
[build-dependencies]
selected = "1"
[build_dependencies]
ignored = "1"
[target.unix.dev-dependencies]
modern_target = "1"
[target.unix.dev_dependencies]
legacy_target = "1"
"""
    index = index_for({"Cargo.toml": data}, rule("rust"))
    assert not index.input_errors
    package = index.rust_packages["Cargo.toml"]
    assert package["name"] == "modern"
    assert {row.alias for row in package["dependencies"]} == {"selected", "modern_target"}


@pytest.mark.parametrize("pattern,unknown", [
    ("packages/{core,ui}", False),
    ("packages/{core,{ui,extra}}", True),
    ("packages/{core,ui", True),
    ("packages/@(core|ui)", True),
    ("packages/!(extra)", True),
    ("packages/{[^x]*,ui}", True),
    ("packages/{core,ui}[!x]", True),
    ("packages/[a-z]*", True),
])
def test_workspace_braces_and_unsupported_patterns(pattern, unknown):
    files = {
        "package.json": '{"workspaces":["' + pattern + '","!packages/ui"]}',
        "packages/core/package.json": '{"name":"@work/core"}',
        "packages/ui/package.json": '{"name":"@work/ui"}',
        "packages/extra/package.json": '{"name":"@work/extra"}',
    }
    index = index_for(files, rule("jsts"))
    assert not index.input_errors
    assert index.jsts_tsconfigs[""]["workspace_unknown"] is unknown
    assert index.jsts_workspaces == ({} if unknown else {"@work/core": ("packages/core",)})


def test_workspace_negated_class_in_braces_cannot_resolve_as_external():
    from goodfence.langs.jsts import scan_jsts

    files = {
        "package.json": '{"workspaces":["packages/{[^x]*,ui}"]}',
        "packages/core/package.json": '{"name":"@work/core"}',
        "packages/core/index.js": "",
        "app/index.js": 'require("@work/core")',
    }
    sink = Sink()
    index = index_for(files, rule("jsts", ("app/**",)))
    scan_jsts({"app/index.js": files["app/index.js"]}, layer_sink=sink, manifest_index=index)
    [ref] = sink.refs
    assert {candidate.kind for candidate in ref.candidates} == {"unresolved"}


def test_ancestors_terminate_at_filesystem_root():
    # Run in a child so a regression fails by timeout instead of hanging the suite.
    import subprocess
    import sys
    from itertools import islice

    assert list(islice(ancestors("/"), 8)) == ["/", ""]
    assert list(islice(ancestors("/a/b"), 8)) == ["/a/b", "/a", "/", ""]
    assert list(islice(ancestors("a/b"), 8)) == ["a/b", "a", ""]
    result = subprocess.run([sys.executable, "-c", """
from goodfence.langs.registry import scan_files
scan_files({"/a.ts": "import './b';", "/b.ts": ""})
"""], capture_output=True, text=True, timeout=20)
    assert result.returncode == 0, result.stderr


# Real-world parity: uv-keyring's spacing must report the `cargo metadata` spelling of its target scope.
CFG_SCOPES = [
    ('cfg(any(target_os = "linux",target_os = "freebsd", target_os = "openbsd"))',
     'cfg(any(target_os = "linux", target_os = "freebsd", target_os = "openbsd"))'),
    ('cfg( all( unix ,not(target_os="macos"), ) )', 'cfg(all(unix, not(target_os = "macos")))'),
    ('cfg(feature  =  "a ,b=c ( d )")', 'cfg(feature = "a ,b=c ( d )")'),  # String literals stay verbatim.
    ('cfg(unix)', 'cfg(unix)'),
    ('x86_64-unknown-linux-gnu', 'x86_64-unknown-linux-gnu'),  # Plain target triples stay verbatim.
    ('cfg(not(a,b))', 'cfg(not(a,b))'),  # Cargo rejects malformed predicates; never guess their spelling.
    ('cfg(a b)', 'cfg(a b)'),
    ('cfg(any(x = "y"', 'cfg(any(x = "y"'),
]


@pytest.mark.parametrize(("raw", "canonical"), CFG_SCOPES)
def test_cargo_cfg_target_scope_matches_cargo_metadata_spelling(raw, canonical):
    from goodfence.langs.rust import scan_rust

    files = {"Cargo.toml": f"[package]\nname = \"keyring\"\n[target.'{raw}'.dependencies]\nlinux-keyutils = \"1\"\n",
             "src/lib.rs": ""}
    index = index_for(files, rule("rust"))
    assert not index.input_errors
    [dep] = index.rust_packages["Cargo.toml"]["dependencies"]
    assert dep.table == ("target", canonical, "dependencies")
    assert dep.offset == files["Cargo.toml"].index("linux-keyutils")
    sink = Sink()
    scan_rust(files, layer_sink=sink, manifest_index=index)
    [ref] = [ref for ref in sink.refs if ref.site.form == "cargo-dep"]
    assert ref.target_scope == canonical
    assert ref.site.provenance == f'["target",{json.dumps(canonical)},"dependencies","linux-keyutils"]'
