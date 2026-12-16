from __future__ import annotations

import json

import pytest

from goodfence.cli import main
from goodfence.layer_config import compact_json
from goodfence.langs.python import scan_python
from goodfence.model import LayerKey
from tests._kit import git_commit_all, git_init_and_commit, git_run, run_check_json
from tests.test_layers_authority import check, configure, hard, put, seed
from tests.test_layers_manifests import Sink, index_for, rule


def scan(files, sources=("**",), extra=()):
    sink = Sink()
    scan_python(files, layer_sink=sink, manifest_index=index_for(files, rule("python", sources), extra=extra))
    return sink


def test_python_script_sibling_namespace_and_relative_resolution():
    files = {"scripts/run.py": "import helper, namespace.missing, namespace.real\nfrom . import helper",
             "scripts/helper.py": "", "src/namespace/real.py": ""}
    sink = scan(files, ("scripts/run.py",))
    assert {ref.raw_operand: ref.candidates[0].target for ref in sink.refs} == {
        "helper": "scripts/helper.py", "namespace.missing": "namespace", "namespace.real": "src/namespace/real.py", ".helper": "scripts/helper.py",
    }
    assert ("python", "path", "scripts/helper.py") in sink.owners
    assert all(ref.site.offset == 0 for ref in sink.refs if ref.site.form == "py-import")


@pytest.mark.parametrize("initializer", ['sub = 9', 'from somewhere import *', 'def __getattr__(name): return 2', 'exec(code)'])
def test_python_from_child_retains_mixed_or_uniform_owners(initializer):
    files = {"entry.py": "from pkg import sub", "pkg/__init__.py": initializer, "pkg/sub.py": ""}
    sink = scan(files, ("entry.py",))
    base, child = sink.refs
    assert {c.target for c in base.candidates} == {"pkg/__init__.py"}
    candidates = {c.target for c in child.candidates}
    assert candidates == {"pkg/__init__.py", "pkg/sub.py"}
    for forbidden, expected in [({"pkg/sub.py"}, {False, True}), (candidates, {True}), (set(), {False})]:
        assert {target in forbidden for target in candidates} == expected


def test_python_initializer_proof_test_sources_and_absolute_name_provenance():
    files = {"tests/test_example.py": "from pkg import sub\nimport fastapi.routing\n",
             "pkg/__init__.py": '"""docs"""\nfrom __future__ import annotations\nother = 1',
             "pkg/sub.py": "", "fastapi/__init__.py": "", "fastapi/routing.py": ""}
    sink = scan(files, ("tests/**",))
    assert ("python", "tests/test_example.py") in sink.sources
    refs = {ref.raw_operand: ref for ref in sink.refs}
    assert [c.target for c in refs["pkg.sub"].candidates] == ["pkg/sub.py"]
    assert refs["fastapi.routing"].site.provenance == "python-import-name"
    assert refs["fastapi.routing"].candidates[0].target == "fastapi/routing.py"


def test_python_loader_multibyte_alias_shadowing_and_computed_stability():
    loader_prefix = "from importlib import import_module as load\ndef run(key):\n    é = 1; "
    tail = (
        "\ndef unrelated(load):\n    load('ignore')\n"
        "def shadow():\n    def __import__(name): return name\n    __import__('ignore')\n"
        "def uncertain(flag):\n    from builtins import __import__\n    if flag: __import__ = other\n    __import__('maybe')\n"
    )
    def measured(expression):
        src = loader_prefix + expression + tail
        sink = scan({"entry.py": src}, ("entry.py",))
        refs = [ref for ref in sink.refs if ref.site.form == "py-load"]
        assert len(refs) == 2
        assert refs[0].site.offset == src.index("load(", src.index("é"))
        assert refs[0].site.line == 3
        assert all(ref.candidates[0].kind == "unresolved" for ref in refs)
        assert json.loads(refs[0].raw_operand)[0] == "importlib.import_module"
        return refs[0].raw_operand

    assert measured('load("prefix." + key)') == measured('load( "prefix."  +  key )')
    assert measured('load("prefix." + key)') != measured('load("other." + key)')


def test_python_literal_relative_loader_and_formatter_target():
    prefix = "import importlib as il\n"
    paths = {"src/pkg/__init__.py": "", "src/pkg/sub.py": ""}
    for line in ("il.import_module('.sub', 'pkg')", "il.import_module( '.sub' , package='pkg' )"):
        sink = scan({**paths, "src/pkg/test_loader.py": prefix + line}, ("src/pkg/test_loader.py",))
        [ref] = [item for item in sink.refs if item.site.form == "py-load"]
        assert ref.candidates[0].target == "src/pkg/sub.py"
        assert ref.site.offset == len(prefix)
        assert not ref.site.provenance


@pytest.mark.parametrize("source", ["\nif:\n", "\ntype Alias = int\n", '\nf"{value["key"]}"\n',
                                    '\nf"{value # comment\n}"\n', '\nf"{a:{b:{c}}}"\n'])
def test_python_syntax_error_uses_portable_profile(source):
    sink = scan({"tests/test_broken.py": source})
    [error] = sink.errors
    assert (error.input_path, error.cause, error.line) == ("tests/test_broken.py", "python-syntax", 2)


def test_python_legacy_and_layer_byte_reads_remain_compatible():
    sink = Sink()
    scan_python({"guarded.py": "# coding: latin-1\r\né = 1; import fastapi".encode("latin-1")}, layer_sink=sink)
    [ref] = sink.refs
    assert (ref.site.offset, ref.site.line) == (len("# coding: latin-1\né = 1; "), 2)
    assert ref.candidates[0].target == "fastapi"


def test_python_portable_fstrings_still_allow_other_quotes_and_triple_quoted_newlines():
    sink = scan({"entry.py": '''label = f"{item['name']}"
value = f"""{(
    thing
)}"""
__import__(label)
'''})
    assert not sink.errors
    [ref] = sink.refs
    loader, argument = json.loads(ref.raw_operand)
    assert loader == "__import__"
    assert json.loads(argument) == [["NAME", "label"]]


def test_python_comprehension_shadow_stays_local():
    sink = scan({"entry.py": '[__import__("ignored") for __import__ in callbacks]\n__import__("external")'})
    [ref] = sink.refs
    assert ref.candidates[0].target == "external"


def test_python_relative_loader_preserves_external_package_and_local_proof():
    files = {
        "pkg/__init__.py": "", "pkg/local.py": "",
        "pkg/main.py": ('import importlib.util\n'
                        'importlib.import_module(".routing", package="fastapi")\n'
                        'importlib.import_module(".local", package="pkg")\n'
                        'importlib.import_module(".missing", package="pkg")\n'
                        'from .missing import absent\nfrom .. import outside\n'),
    }
    refs = sorted(scan(files, ("pkg/main.py",)).refs, key=lambda ref: ref.site.offset)[1:]
    assert [(ref.candidates[0].owner_kind, ref.candidates[0].target) for ref in refs] == [
        ("external", "fastapi"), ("path", "pkg/local.py"), ("unresolved", ""),
        ("local_unknown_path", ""), ("unresolved", ""),
    ]


def test_python_loader_recognizes_submodule_bindings_and_visits_function_headers():
    source = '''import importlib.machinery
import importlib.util as util
from importlib import import_module as load
util.import_module("not-a-loader")
f = lambda a=importlib.import_module("lambda_pos"), *, b=load("lambda_kw"): a
@decorate(load("decorator"))
def f(a: load("pos_only"), /, b: load("pos") = load("default"), *c: load("vararg"),
      d: load("kw_only") = load("kw_default"), **e: load("kwarg")) -> load("return"):
    pass
async def g(a: load("async_argument")):
    pass
'''
    refs = [ref for ref in scan({"entry.py": source}).refs if ref.site.form == "py-load"]
    assert {ref.candidates[0].target for ref in refs} == {
        "lambda_pos", "lambda_kw", "decorator", "pos_only", "pos", "default", "vararg",
        "kw_only", "kw_default", "kwarg", "return", "async_argument",
    }
    assert len(refs) == 12


def test_python_parenthesized_loader_computed_keys_match_across_tokenizers():
    source = '''import importlib
def f(naḿe):
    (importlib.import_module # comment with (
     )(
        naḿe,
    )
    importlib.import_module(f"pkg.{naḿe!r:>{4}}")
    importlib.import_module("fastapi")
'''
    sink = scan({"entry.py": source})
    assert not sink.errors
    first, second, third = (ref for ref in sink.refs if ref.site.form == "py-load")
    assert json.loads(json.loads(first.raw_operand)[1]) == [["NAME", "naḿe"], ["OP", ","]]
    assert json.loads(json.loads(second.raw_operand)[1]) == [["STRING", 'f"pkg.{naḿe!r:>{4}}"']]
    assert third.candidates[0].target == "fastapi"


def test_python_unicode_operand_has_portable_layer_key(tmp_path):
    repo = tmp_path / "repo"
    path = "app/main.py"
    source = "__import__(a\u03011e+2)\n"
    boundary = rule("python", ("app/**",), externals=("fastapi",))
    git_init_and_commit(repo, {path: source})
    configure(repo, boundary)
    tokens = compact_json([["NAME", "a\u03011e"], ["OP", "+"], ["NUMBER", "2"]])
    operand = compact_json(["py-load", compact_json(["__import__", tokens])])
    assert seed(repo, boundary) == {LayerKey("guard", "python", path, "unresolved", operand)}
    git_commit_all(repo, "record exact loader debt")
    git_run(repo, "checkout", "-b", "candidate")
    put(repo, path, "__import__(a\u03011e + 2)  # spacing only\n")
    git_commit_all(repo, "edit trivia")
    assert not hard(check(repo))


def test_python_deep_cycle_warns_when_unguarded_and_fails_when_guarded(tmp_path, capsys):
    repo = tmp_path / "repo"
    git_init_and_commit(repo, {"a/__init__.py": "", "b/__init__.py": ""})
    boundary = rule("python", ("a/**",), externals=("fastapi",))
    configure(repo, boundary)
    seed(repo, boundary)
    git_commit_all(repo, "protect a")
    git_run(repo, "checkout", "-b", "candidate")
    args = ("--ci", "--target", "main")
    put(repo, "b/x.py", "import b.y\n")
    short = "import b.x\n"
    deep = short + "value = 1" + "+1" * 200_000 + "\n"
    put(repo, "b/y.py", short)
    git_commit_all(repo, "add detectable cycle")
    rc, report = run_check_json(repo, *args, capsys=capsys)
    assert rc == 1
    assert any(item["rule"] == "goodfence-cycle-new" for item in report["findings"])

    put(repo, "b/y.py", deep)
    git_commit_all(repo, "deep unguarded expression")
    rc, report = run_check_json(repo, *args, capsys=capsys)
    assert rc == 0
    assert [(item["severity"], item["rule"], item["file"]) for item in report["findings"]] == [
        ("WARN", "goodfence-parse-skipped", "b/y.py"),
    ]

    put(repo, "a/y.py", deep)
    git_commit_all(repo, "deep guarded expression")
    assert main(["check", "--root", str(repo), *args]) == 2
    assert "python-parse-cap" in capsys.readouterr().err


def test_python_deep_initializer_is_only_fatal_when_guarded():
    files = {"other/__init__.py": "x = " + "+".join(["1"] * 200_000), "app/main.py": "import fastapi"}
    assert not scan(files, ("app/**",)).errors
    assert [error.cause for error in scan(files, ("other/**",)).errors] == ["python-parse-cap"]

    # Guarded 2000-term BinOp and 250-deep IfExp must traverse iteratively without python-parse-cap.
    deep_ok = {
        "p/binop.py": "def f():\n    __import__('fastapi')\n    return " + "+".join(["1"] * 2000) + "\n",
        "p/ifexp.py": "def g():\n    __import__('fastapi')\n    return " + "1 if 1 else " * 250 + "1\n",
    }
    sink = scan(deep_ok, ("p/**",))
    assert not sink.errors
    assert sorted(ref.source for ref in sink.refs) == ["p/binop.py", "p/ifexp.py"]


@pytest.mark.parametrize("source", [
    'slots[__import__("json")], other = values',
    '[other, *slots[__import__("json")]] = values',
    '([other, slots[__import__("json")].value],) = values',
    'slots[__import__("json")], other = also[0], third = values',
    'for (slots[__import__("json")], other) in values: pass',
    'async def go():\n    async for (slots[__import__("json")], other) in values: pass',
    'with context as (slots[__import__("json")], other): pass',
    'async def go():\n    async with context as (slots[__import__("json")], other): pass',
    'del [slots[__import__("json")], other]',
    'slots[__import__("json")].value += 1',
    'result = [other for (slots[__import__("json")], other) in values]',
])
def test_python_loader_in_nested_assignment_targets(source):
    sink = scan({"entry.py": source})
    assert not sink.errors
    [ref] = sink.refs
    assert (ref.site.form, ref.candidates[0].owner_kind, ref.candidates[0].target) == ("py-load", "external", "json")


def test_python_dynamic_loader_in_unpacking_target_is_unresolved():
    [ref] = scan({"entry.py": "slots[__import__(name)], other = values"}).refs
    assert ref.candidates[0].kind == "unresolved"


@pytest.mark.parametrize(("source", "target"), [
    ("import forbidden.secret", "forbidden/secret.py"),
    ("from acme.forbidden import secret", "acme/forbidden/__init__.py"),
    ("from acme import secret", "acme/secret.py"),
])
def test_python_root_namespace_packages(source, target):
    sink = scan({"app/main.py": source + "\nimport genuine_external.child\n", target: "secret = 1"},
                ("app/main.py",))
    assert [ref.candidates[0].target for ref in sink.refs] == [target, "genuine_external"]
    assert sink.refs[-1].candidates[0].kind == "external"


@pytest.mark.parametrize("loader", ["builtins", "b"])
def test_python_builtins_module_loader(loader):
    imported = "import builtins" if loader == "builtins" else "import builtins as b"
    source = f'{imported}\n{loader}.__import__("json")\n{loader}.__import__("pkg.secret")\n'
    source += f'def shadow({loader}):\n    {loader}.__import__("ignore")\n'
    refs = scan({"entry.py": source, "pkg/secret.py": ""}, ("entry.py",)).refs
    assert [(ref.candidates[0].kind, ref.candidates[0].target) for ref in refs if ref.site.form == "py-load"] == [
        ("external", "json"), ("path", "pkg/secret.py"),
    ]


@pytest.mark.parametrize("call", [
    '__import__("secret", *extra)',
    '__import__(*extra, name="secret")',
    '__import__("secret", *extra, level=0)',
])
def test_python_starred_builtin_arguments_are_unresolved(call):
    source = "extra = [globals(), locals(), (), 1]\n" + call
    [ref] = scan({"pkg/entry.py": source, "pkg/__init__.py": "", "pkg/secret.py": ""}, ("pkg/entry.py",)).refs
    assert ref.site.form == "py-load" and ref.candidates[0].kind == "unresolved"


@pytest.mark.parametrize("source", [
    """def init():
    global importlib
    import importlib
init()
importlib.import_module("pkg.secret")
""",
    """def outer():
    def init():
        nonlocal il
        import importlib as il
    il = None
    init()
    il.import_module("pkg.secret")
""",
    """def outer():
    il = None
    def intermediate():
        def init():
            nonlocal il
            import importlib as il
        init()
    intermediate()
    il.import_module("pkg.secret")
""",
])
def test_python_importlib_binding_redirects(source):
    sink = scan({"entry.py": source, "pkg/secret.py": ""}, ("entry.py",))
    assert not sink.errors
    [ref] = [ref for ref in sink.refs if ref.site.form == "py-load"]
    assert json.loads(ref.raw_operand) == ["importlib.import_module", "pkg.secret"]
    assert ref.candidates[0].kind == "unresolved"


@pytest.mark.parametrize(("source", "directory", "target"), [
    ("from alembic import command", "alembic", "alembic"),
    ("import docker", "docker", "docker"),
    ("import celery", "celery", "celery"),
    ("import logging.config", "logging", "logging"),
    ("from email import message", "email", "email"),
    ("import platform", "platform", "platform"),
])
def test_python_r7_namespace_portion_does_not_shadow_external(source, directory, target):
    [ref] = scan({"app/main.py": source, directory + "/env.py": ""}, ("app/main.py",)).refs
    assert [(c.kind, c.target) for c in ref.candidates] == [("external", target)]


def test_python_r7_absolute_import_retains_root_and_script_candidates():
    files = {"app/main.py": "import example", "app/example.py": "", "example/__init__.py": ""}
    [ref] = scan(files, ("app/main.py",)).refs
    assert {c.target for c in ref.candidates} == {"app/example.py", "example/__init__.py"}


def test_python_r7_script_directory_namespace_submodule():
    files = {
        "services/api/app.py": "import example.secret\nfrom example import secret",
        "services/api/example/secret.py": "",
    }
    refs = scan(files, ("services/api/app.py",)).refs
    assert [r.candidates[0].target for r in refs] == ["services/api/example/secret.py"] * 2


@pytest.mark.parametrize(("source_path", "source", "target"), [
    ("acme/app/main.py", "from . import helper", "acme/app/helper.py"),
    ("acme/app/__init__.py", "from ..shared import helper", "acme/shared/helper.py"),
])
def test_python_r7_relative_namespace_import(source_path, source, target):
    [ref] = scan({source_path: source, target: ""}, (source_path,)).refs
    assert ref.candidates[0].target == target


@pytest.mark.parametrize("source", [
    "__import__('pkg', fromlist=['secret'])",
    "__import__('pkg', globals(), locals(), ('secret',))",
    "import builtins\nbuiltins.__import__('pkg', fromlist={'secret'})",
    "__builtins__.__import__('pkg', fromlist=['secret'])",
])
def test_python_r7_builtin_fromlist_submodule(source):
    sink = scan({"pkg/app.py": source, "pkg/__init__.py": "", "pkg/secret.py": ""}, ("pkg/app.py",))
    loads = [ref for ref in sink.refs if ref.site.form == "py-load"]
    assert [ref.candidates[0].target for ref in loads] == ["pkg/__init__.py", "pkg/secret.py"]


def test_python_r7_builtin_dynamic_fromlist_retains_package():
    refs = scan({"entry.py": "names = ['secret']\n__import__('pkg', fromlist=names)", "pkg/__init__.py": ""}).refs
    assert [(ref.candidates[0].kind, ref.candidates[0].target) for ref in refs] == [
        ("path", "pkg/__init__.py"), ("unresolved", ""),
    ]


@pytest.mark.parametrize(("source", "kind"), [
    ("__import__: object\n__import__('json')", "external"),
    ("import importlib\nimportlib: object\nimportlib.import_module('json')", "external"),
    ("from importlib import import_module\nimport_module: object\nimport_module('json')", "external"),
    ("__import__ = None\ndel __import__\n__import__('json')", "external"),
    ("class A:\n __import__ = None\n class B:\n  data = __import__('json')", "external"),
    ("class A:\n __import__ = None\n class B:\n  def load(self): return __import__('json')", "external"),
    ("False and (__import__ := None)\n__import__('json')", "unresolved"),
    ("import importlib\nTrue or (importlib := None)\nimportlib.import_module('json')", "unresolved"),
    ("1 if True else (__import__ := None)\n__import__('json')", "unresolved"),
])
def test_python_r7_builtin_scope_and_conditional_binding(source, kind):
    sink = scan({"entry.py": source})
    [ref] = [item for item in sink.refs if item.site.form == "py-load"]
    assert ref.candidates[0].kind == kind
    assert ref.candidates[0].target == ("json" if kind == "external" else "")


def test_python_r7_exception_alias_shadows_importlib_inside_handler():
    source = """import importlib
try:
    raise ValueError()
except ValueError as importlib:
    importlib.import_module('ignored')
else:
    importlib.import_module('json')
"""
    sink = scan({"entry.py": source})
    [ref] = [item for item in sink.refs if item.site.form == "py-load"]
    assert ref.candidates[0].target == "json"
