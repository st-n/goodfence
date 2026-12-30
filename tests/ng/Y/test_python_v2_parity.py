"""Run directly with python3.14 -I -S tests/ng/Y/test_python_v2_parity.py."""

import ast
import io
import json
import random
import tokenize
import warnings
from pathlib import Path
import subprocess
import sys
import unicodedata

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "src"))
from goodfence.facts import collect_facts
from goodfence.langs.python import _is_test_py, _python_module_info, _python_blob


def build():
    output = subprocess.check_output(
        [
            "cargo",
            "build",
            "--manifest-path",
            ROOT / "rust/Cargo.toml",
            "--locked",
            "--lib",
            "--message-format=json-render-diagnostics",
        ]
    )
    libs = {}
    dep_dirs = set()
    for row in map(json.loads, output.splitlines()):
        if row.get("reason") != "compiler-artifact":
            continue
        target_name = row["target"]["name"]
        for fn in row.get("filenames", ()):
            path = Path(fn)
            if path.suffix in (".rlib", ".so", ".dylib", ".dll"):
                dep_dirs.add(path.parent)
                if path.suffix == ".rlib" and target_name not in libs:
                    libs[target_name] = path
    target = libs["goodfence_native"].parent
    exe = target / "python_oracle"
    cmd = ["rustc", "--edition=2024", HERE / "oracle.rs", "-o", exe]
    for dep_dir in sorted(dep_dirs):
        cmd.extend(["-L", f"dependency={dep_dir}"])
    cmd.extend(
        [
            "--extern",
            f"goodfence_native={libs['goodfence_native']}",
            "--extern",
            f"serde_json={libs['serde_json']}",
        ]
    )
    subprocess.run(cmd, check=True)
    return exe


def native(exe, files):
    data = b"".join(json.dumps([p, _is_test_py(p), list(b)]).encode() + b"\n" for p, b in files.items())
    return [json.loads(x) for x in subprocess.check_output([exe], input=data, timeout=30).splitlines()]


def project(rows, files):
    # FileFacts holds unresolved requests. Resolve against only this input set
    # and keep the earliest site for each edge, as GraphBuilder does.
    modules = _python_module_info(files)
    owners = {}
    for pkg, mod in modules.values():
        owners.setdefault(mod, set()).add(pkg)
    sites = {}
    result = {}
    for f, cookie in rows:
        path = f["raw_path"]
        data = files[path]
        try:
            encoding = tokenize.detect_encoding(io.BytesIO(data).readline)[0]
            expected_cookie = [encoding, data.decode(encoding)]
        except (LookupError, UnicodeError, SyntaxError):
            expected_cookie = None
        assert cookie == expected_cookie, (path, cookie and cookie[0], expected_cookie and expected_cookie[0])
        pkg, mod = modules.get(path, ("", ""))
        parent = mod.split(".")
        if not path.endswith("__init__.py"):
            parent.pop()
        if pkg and (path.startswith("src/") or path.startswith("fixture")):
            # Also compare unresolved external requests and individual
            # statement keys, neither of which survives facts/1 projection.
            text = data.decode("utf-8", "replace").replace("\r\n", "\n").replace("\r", "\n")
            blob = _python_blob(path, text, True, None, None)
            requests = []
            for op in blob.graph_ops:
                line, _, *args = op.args
                if op.tag == "py-import":
                    requests.extend(("import", name, line) for name in args[0])
                else:
                    name, level, children, _ = args
                    requests.extend(("from", "." * level + name + " import " + c, line) for c in children)
            assert [
                (r["kind"], r["raw_spec"], r["line"]) for r in f["imports"] if r["scope"] == "Module"
            ] == requests, path
            assert {b["symbol"]: b["seed_hashes"] for b in f["bodies"]} == {
                fn.id_suffix: [int.from_bytes(st.key8, "big") for st in fn.statements] for fn in blob.functions
            }, path
        for req in f["imports"]:
            if req["scope"] != "Module":
                continue
            name, _, child = req["raw_spec"].partition(" import ")
            level = len(name) - len(name.lstrip("."))
            if level:
                base = parent[: max(0, len(parent) + 1 - level)]
                name = ".".join(filter(None, [*base, name[level:]]))
            if not name:
                continue
            for target in [name] + ([name + "." + child] if child and child != "*" else []):
                while target:
                    candidates = owners.get(target, set())
                    if pkg in candidates or len(candidates) == 1:
                        if pkg not in candidates:
                            edge = ("cross_shard", pkg, pkg, next(iter(candidates)))
                        elif target != mod:
                            edge = ("graph", pkg, mod, target)
                        else:
                            break
                        site = (path, req["line"])
                        sites[edge] = min(site, sites.get(edge, site))
                        break
                    target = target.rpartition(".")[0]
        skips, supps = [], []
        for d in f["directives"]:
            if d["kind"] == "skip":
                if d["rule"] == "goodfence-test-skip-exempt":
                    continue
                symbol, actual = d["detail"].split("\0", 1)
                skips.append(dict(rule=d["rule"], line=d["line"], symbol=symbol, actual=actual))
            else:
                assert d["kind"] == "suppression"
                supps.append(dict(line=d["line"], kind=d["rule"], lint=d["detail"], package=pkg))
        functions = []
        for body in f["bodies"]:
            assert len(body.pop("seed_hashes")) == body["statement_count"]
            functions.append(body)
        # `goodfence facts` leaves this cause out too: only layer rules read it.
        errors = [e for e in f["errors"] if e["cause"] != "python-syntax"]
        for e in errors:
            if e["cause"] == "parse-skipped":
                assert e["line"] == 0 and e["detail"] == ""
                e.update(line=None, detail=pkg)
        result[path] = dict(
            record="file",
            path=path,
            role=f["role"].lower(),
            language="python",
            content_sha256=f["content_sha256"],
            line_count=f["line_count"],
            token_count=f["token_count"],
            imports=[],
            edges=[],
            functions=sorted(functions, key=lambda b: (b["symbol"], b["start_line"], b["end_line"], b["body_digest"])),
            errors=errors,
            skips=sorted(skips, key=lambda s: (s["rule"], s["line"], s["symbol"], s["actual"])),
            suppressions=sorted(supps, key=lambda s: (s["line"], s["kind"], s["lint"])),
        )
    for edge, (path, line) in sorted(sites.items()):
        result[path]["imports"].append([*edge, line])
    assert len(rows) == len(result) == len(files)
    return [result[p] for p in sorted(result)]


def needs_newer_python(data):
    """Python 3.15 allows `[*y for y in v]`. Older ones name exactly this in their error, so they are no judge of it."""
    try:
        compile(data, "x.py", "exec")
    except SyntaxError as error:
        return "unpacking cannot be used in" in str(error)
    except (ValueError, RecursionError, MemoryError):
        pass
    return False


def right_ends(expected, files):
    """The Python engine ends a function on its first line if the file has a byte order mark. Without the mark it is right."""
    mark = b"\xef\xbb\xbf"
    plain = {p: b.removeprefix(mark) for p, b in files.items() if b.startswith(mark)}
    if not plain:
        return
    ends = {r["path"]: r["functions"] for r in collect_facts(files=plain, langs="python", detector="goodfence/2")[1]}
    for row in expected:
        if row["path"] in ends and row["functions"]:
            for marked, right in zip(row["functions"], ends[row["path"]], strict=True):
                assert marked == right | {"end_line": marked["start_line"]}, row["path"]
                marked["end_line"] = right["end_line"]


def differences(exe, files):
    header, expected = collect_facts(files=files, langs="python", detector="goodfence/2")
    assert header["schema"] == "facts/1" and header["python_version"].startswith("3.14."), header
    right_ends(expected, files)
    items = list(files.items())
    rows = []
    for i in range(0, len(items), 100):
        rows.extend(native(exe, dict(items[i : i + 100])))
    actual = project(rows, files)
    for a, b in zip(actual, expected, strict=True):
        assert a.keys() == b.keys() and a["path"] == b["path"]
        for key in b:
            if a[key] != b[key] and not needs_newer_python(files[b["path"]]):
                yield b["path"], key, a[key], b[key]


def shrink(data, fails):
    for lines in (True, False):
        parts = data.splitlines(keepends=True) if lines else [data[i : i + 1] for i in range(len(data))]
        width = len(parts) // 2
        while width:
            i = 0
            while i < len(parts):
                trial = parts[:i] + parts[i + width :]
                if fails(b"".join(trial)):
                    parts = trial
                else:
                    i += width
            width //= 2
        data = b"".join(parts)
    return data


def read_only_by_native():
    """Valid files that the Python engine leaves out: other encodings, and forms newer than the running Python."""
    files = {
        "star.py": b"def f(v): return [*y for y in v]\n",
        "latin.py": b"# coding: latin-1\ndef f(): return caf\xe9.attr(1)\n",
        "mark.py": b"# -*- coding: latin-1 -*-\nimport pytest\n@pytest.m\xaark.skip\ndef f(): assert False\n",
        "euro.py": b"# coding: cp1252\ndef f(): return g('\x80')\n",
    }
    return files, {"mark.py": ["goodfence-test-skip-added"]}


def adversarial():
    nested = "value"
    for _ in range(32):
        nested = 'f"inner {' + nested + '}"'
    cases = [
        "a + b = c",
        "bad() = x",
        "x=1+2=4",
        "def f(x=1,y): pass",
        "if 1:\n  pass\nelse:\n  pass\nfinally:\n  pass",
        r"x = '\x'",
        r"def f(): return f'hi \N{SNOWMAN} {x}'",
        "async def f():\n async with a() as x,b: await x.work()",
        'def f(x):\n match x:\n  case {"a": a, "b": b}: return x.m(a,b)\n  case 2 | 3: pass\n  case None: pass\n  case _: pass',
        "def f():\n try: a()\n except* E as e: f(e)",
        "def f():\n type T[X: int] = list[X]",
        "def f(x):\n match x:\n  case [a,b,*rest]: pass\n  case Foo(x, y=True) if x: return x+1\n  case _: return None",
        "def f(x):\n if x: return x.m(3)\n elif x + 5: x -= 3\n else: x=y=z\n return x\n",
        "def f(x):\n for i in range(1,10): x += i\n else: return abc.method(x)\n",
        "def f():\n    with (a() as x, b() as y): x.y(1)\n",
        "x = 0b2",
        "a = 1\\\n",
        'x=1\r@pytest.mark.skip("oops")\r',
        'from pytest import xfail as fail\nfail("oops")\n',
        'from unittest import SkipTest as Ignore\nraise Ignore("err")',
        '@pytest.mark.skip(reason=f"{{}} {x}")\ndef f():pass',
        '@pytest.mark.skip(reason=f"{{}} RePrOduCeR : {x}")\ndef f():pass',
        'f"{(x))!r:>{w}}"',
        't"{x:>{w]}}"',
        "a.m(kw=*x)",
        "x = obj[1:*None]",
        "x = {*key:1}",
        "a=1\n  @skip\n",
        'def f():\n    x = t"hello {who}" t"{}"\n',
        'def f(): return (t"{x}" t"{y}")',
        "def f():\r    pytest.skip('later')\r",
        "x=1 #type:ignore [arg] #pylint:disable=foo",
        "def f(): return f'{x:{{}}}'",
        "f'{x}}'",
        "f'{x! r}'",
        "x=bt'bad'",
        "def f(): return " + 'f"{' * 149 + "x" + '}"' * 149,
        'f"{' * 150 + "x" + '}"' * 150,
        "(" * 201 + "x" + ")" * 201,
        "def f(): return f'{x:{a:{b:{c}}}}'",
        b"",
        b"# coding: cp1252\nx='\x81'\n",
        b"x = 1\n# \x00",
        b"# coding: utf-8\n\x01\x02\x07\x08\x0b\x0c\x0e\x1f\x7f\ndef g(a, b):\n    return a + b\n",
        b"import os\nf\x1dom sys import argv\ndef run(x, y):\n    return f'{x}\x14{y}'\n",
        b"L\r\x97\x81R\xef\ndef f(): return 1\n",
        b"x=1\r\r",
        b"x=1\r\xc3\xa9=2\n",
        b"x=1\r# '''\nimport pytest\n@pytest.mark.skip\ndef test_s(): assert 0\n# '''\n",
        b"\xef\xbb\xbffrom pytest import skip\nskip('flaky')\n",
        ("def f():\n    return " + "+".join(["1"] * 2000) + "\n").encode(),
        ("def f():\n    return " + "1 if 1 else " * 250 + "1\n").encode(),
        b"#!/usr/bin/python\n# coding=latin-1\ndef f(): return g('caf\xe9')\n",
        b"\xef\xbb\xbf# coding: utf-8-sig\ndef f():\n return a.b(1)\n",
        b"\xef\xbb\xbf# coding: latin-1\nx=1\n",
        b"# coding: unknown\nx=1\n",
        b"x=1\n# coding: latin-1\nx='\xe9'\n",
        b"# coding: cp1252\nx='\x80'\n",
        "def foo():\r    return a.b(1)\r",
        "def f():\r\n return obj.m(42)\r\n",
        "def fe\u0301(e\u0301):\n    é = e\u0301.fé(1); return é.me\u0301(kw=2)\n",
        "def f(a):\n return " + nested,
        '''def f(): return f"{f"{d["foo"]!r}":>{width}.{prec}f}"''',
        '''def f(): return f"{x # comment
            + 1!r:>{width}}"''',
        '''def f(): return t"hello {x!s:{n}} and {obj.name=}"''',
        '''def f(): return rf"{{a}} {x=:{w:03}} {x:}"''',
        '''def f(): return (b"x" rb'y', u"abc", r"""one
two""", 0x_f, 0o7, .8e-4j, 1_000)''',
        "def f():\n x = 1 + \\\n    2; return x ** -2",
        "def f():\n x = (1,\n # noqa: E501\n 2) # type: ignore[attr]\n return x[:1]",
        "x=1 # RuFf: NOQA: A,B # type: ignore[arg] # pylint: disable=foo,bar\n",
        "@pytest.mark.skip(reason=f'reproducer: {bug}')\ndef demo(): pass",
        "@pytest.mark.skip(reason=t'reproducer: {bug}')\ndef demo(): pass",
        "@unittest.skip(f'bug {x}')\ndef demo(): pass",
        "from unittest import skipIf as s\n@s(True, 'busy')\ndef demo(): pass",
        "from pytest import mark as m, skip as s\n@m.skipif(x)\ndef demo(): s('why')",
        "raise unittest.SkipTest('why')\npytest.xfail('reason')\nself.skipTest()",
        "pytest.skip( # reproducer: comment\n 'busy')",
        "pytest.skip(f'bad {x}'",
        "class C:\n def f(self): pass\n def f(self): return self.foo(1)",
        "def broken(:\n pass",
        "def f():\n    x = ",
        "if True\n    pass\n",
        "def f():\n  pass\n x=2",
        "def f():\n    return '''abc",
        "x=f'unterminated",
        'x=f"{x',
        'x=f"bad}"',
        'x=t"{value:03',
        "x=0x",
        "x = (2+3]",
        "a=\x00",
        "def f():\n    x = [x for x in y if x]\n    return f'{x=}'",
        "def f():\n    try: return a.b(c)\n    except KeyError: return g(x=42)\n",
    ]
    return {f"case{i}.py": s if isinstance(s, bytes) else s.encode() for i, s in enumerate(cases)} | {
        "pkg/__init__.py": b"from . import dep\n",
        "pkg/dep.py": b"import pkg.other\n",
        "pkg/other.py": b"from .dep import x as y\nfrom . import dep\n",
        "pkg/sub/__init__.py": b"from .. import (dep, other)\n",
        "pkg/sub/use.py": b"if TYPE_CHECKING:\n import pkg.dep\nfrom ...pkg import other\n",
    }


def audit_regressions():
    continuations = {
        "expr": b"x = 1 + \\\r\n2\r\n@pytest.mark.skip('smuggled')\r\ndef test_a(): pass\r\n",
        "str": b"s = 'a\\\r\nb'\r\npytest.skip('smuggled')\r\n",
        "fstr": b's = f"a\\\r\n{b}"\r\npytest.skip("later")\r\n',
        "mixed": b"x = 1 + \\\r\n2\r\npytest.skip('first')\r\n# bare\rpass\n",
        "snippet": b"pytest.skip('a\\\r\nb')\r\n",
    }
    cases = {
        "y02_negation": "if not typing.TYPE_CHECKING:\n    import pkg.dep\n    def smuggled(): return a.b(1, 2, 3)\n",
        "y02_or": "if True or x.TYPE_CHECKING:\n    import pkg.dep\n",
        "y02_name": "if (TYPE_CHECKING):\n    import pkg.dep\n",
        "y02_attr": "if (typing.TYPE_CHECKING):\n    import pkg.dep\n",
        "y02_chain": "if ((pkg.typing.TYPE_CHECKING)):\n    import pkg.dep\nelse:\n    import sys\n",
        "y02_and": "if (flag) and (typing.TYPE_CHECKING):\n    import pkg.dep\n",
        "y02_eq": "if flag == typing.TYPE_CHECKING:\n    import pkg.dep\n",
        "y03_alias": "def f():\n    type A = str\n    type B[T] = list[T]\n",
        "y03_missing_equals": "type A[T]\n",
        "y04_lambda": "def f():\n    return (lambda *, a=1, **kw: a + 1)\n",
        "y04_defaults": "def f(): return lambda x=a(), *args, y=b(), z, **kw: x + y",
        "y04_sequence": "def f(x):\n    match x:\n        case [[], (a, b)]: return a + b\n",
        "y04_tuple": "def f(x):\n    match x:\n        case [(a, b), [c], (d,)]: return a + b\n",
        "y04_inside": 'def f(x):\n    return a.b(f"\\\n{x}", 1)\n',
        "y04_adjacent": 'def f(x):\n    return a.b("\\\n" f"{x}", 1)\n',
        "y04_raw": 'def f(x):\n    return a.b(r"\\\n" rf"{x}\\\n", 1)\n',
        "y04_global": "def f(x):\n    match x:\n        case 1:\n            global g\n            return a.b(1, 2)\n",
        "y04_nonlocal": "def f(x):\n    match x:\n        case 1:\n            nonlocal g\n            return a.b(1, 2)\n",
        "y04_nested": """def f(x):
    match x:
        case 1:
            if x:
                def nested(a): return a.b(1, 2)
            class Inner:
                pass
""",
        "y04_decorated": """def f(x):
    match x:
        case 1:
            @wrap(x)
            async def inner[T](a: T=1, *, b=None, **kw: dict) -> T:
                return a
            class Inner(Base, metaclass=Meta):
                def method(self): pass
""",
        "y04_async_with": "async def f():\n    async with cm():\n        def inner(): pass\n",
        "y04_module_with": "async with cm():\n    def outer(): return a.b(1, 2)\n",
        "y04_flat": "def f(x):\n    if x:\n        def nested(): return a.b(1, 2)\n    return a.b(1, 2)\n",
        "y05_high": r'"\U99999999"',
        "y05_max": r'"\U0010ffff"',
        "y05_over": r'f"\U00110000{x}"',
        "y05_raw": r'r"\U99999999"',
        "y05_bytes": r'b"\U99999999"',
    }
    for i, stmt in enumerate([
        "type in items", "type = 1", "type(x)", "type == int", "type is None",
        "type and items", "type or items", "type not in items", "type in [1, 2]",
    ]):
        cases[f"y03_{i}"] = f"def f(type, items):\n    {stmt}\n    return a.b(1, 2, 3)\n"
    for i, name in enumerate(["a·b", "a‿b", "℘", "x²", "a١", "١a", "a½", "a\u0301", "\u0301a", "℮"]):
        cases[f"y05_{i}"] = f"def f({name}): ...\n"
    return {
        # Keep imports in one package so separate callers get separate graph edges.
        "fixture/pkg/__init__.py": b"",
        "fixture/pkg/dep.py": b"",
        **{
            f"{prefix}_y01_{key}.py": data
            for prefix in ("fixture", "tests/test")
            for key, data in continuations.items()
        },
        **{f"fixture/pkg/{key}.py": source.encode() for key, source in cases.items()},
    }


SEED = 314042


def grammar(pairs):
    rng = random.Random(SEED)
    # Draw real operands from the repository alongside synthetic grammar trees.
    tree = ast.parse((ROOT / "src/goodfence/facts.py").read_text())
    leaves = [
        ast.unparse(n) for n in ast.walk(tree) if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name)
    ]

    def expr(depth):
        if not depth:
            return rng.choice(["x", "x.e\u0301", "3.5e-2", "None", "'é'", "0b010", rng.choice(leaves)])
        x, y = expr(depth - 1), expr(depth - 1)
        return rng.choice(
            [
                f"({x} + {y})",
                f"f'item {{({x})!r:>{{w}}}}'",
                f"t'{{({y})=}}'",
                f"a.m({x}, kw={y})",
                f"({x} if test else {y})",
                f"[{x} for z in ({y},)]",
                f"({x}, {y})",
                f"{{key: {x}}}",
                f"obj[{x}:{y}]",
                f"(not {x} or {y})",
            ]
        )

    for i in range(pairs):
        value = expr(rng.randint(1, 3))
        text = f"def f{i}(x):\n    y = {value}\n    return obj.run(y)\n"
        ast.parse(text)
        change = rng.choice(
            [
                ("def ", "def @"),
                ("):", ")"),
                ("y = ", "y = ("),
                ("return ", "return )"),
                ("run(y)", "run(y"),
                (" = ", " = !"),
            ]
        )
        bad = text.replace(*change, 1)
        assert bad != text
        try:
            ast.parse(bad)
        except SyntaxError:
            pass
        else:
            raise AssertionError(bad)
        yield f"valid{i}.py", text.encode()
        yield f"mutation{i}.py", bad.encode()


def mutations(count):
    rng = random.Random(SEED)
    for path, data in grammar(count):
        if path.startswith("mutation"):
            continue
        # Keep byte edits on ASCII boundaries. The pinned tokenizer itself
        # can throw UnicodeDecodeError on a split UTF-8 expression in an f-string.
        clean = data.decode().replace("é", "e").replace("\u0301", "").encode()
        index = rng.randrange(len(clean))
        delete = rng.choice([0, 1])
        insert = (
            bytes([rng.choice(b"abc 2\n#\t=!{:}()[]\x5c\x22'_,.:@+-*&")])
            if not delete or rng.randrange(2)
            else b""
        )
        if clean[index : index + delete] == insert:
            insert = b""
        changed = clean[:index] + insert + clean[index + delete :]
        assert changed != clean
        yield "clean_" + path, clean
        yield "edit_" + path, changed


def test_shrinker_keeps_trigger():
    assert shrink(b"unrelated\nfoo = abcXYZde\nmore\n", lambda b: b"XYZ" in b) == b"XYZ"


def test_python_deep_binop_and_hostile_tokenizer_regressions():
    from goodfence.config import GoodfenceConfig
    from goodfence.model import LayerRule

    deep = ("def f():\n    return " + "+".join(["1"] * 2000) + "\n").encode()
    deep_if = ("def f():\n    return " + "1 if 1 else " * 250 + "1\n").encode()
    smuggle = b"x=1\r# '''\nimport pytest\n@pytest.mark.skip\ndef test_s(): assert 0\n# '''\n"
    latin1_skip = b"# -*- coding: latin-1 -*-\nimport pytest\n\n\n@pytest.m\xaark.skip\ndef test_refund(): assert False\n"
    _, recs = collect_facts(
        files={
            "deep.py": deep,
            "deep_if.py": deep_if,
            "cr_nonascii.py": b"L\r\x97\x81R\xef\ndef f(): return 1\n",
            "cr_cr.py": b"x=1\r\r",
            "smuggle.py": smuggle,
            "tests/test_refund.py": latin1_skip,
            "ctrl.py": b"# coding: utf-8\n\x01\x02\ndef g(a, b):\n    return a + b\n",
        },
        langs="python",
        detector="goodfence/2",
    )
    by_path = {r["path"]: r for r in recs}
    assert by_path["deep.py"]["errors"] == []
    assert by_path["deep.py"]["token_count"] == 4005
    assert by_path["deep.py"]["functions"][0]["body_tokens"] == 4000
    assert by_path["deep_if.py"]["errors"] == []
    assert len(by_path["deep_if.py"]["functions"]) == 1
    assert any(s["rule"] == "goodfence-bare-cr" for s in by_path["cr_nonascii.py"]["skips"])
    assert [s["rule"] for s in by_path["cr_cr.py"]["skips"]] == ["goodfence-bare-cr"]
    assert [(s["rule"], s["line"]) for s in by_path["smuggle.py"]["skips"]] == [
        ("goodfence-bare-cr", 1), ("goodfence-test-skip-added", 3),
    ]
    assert [(s["rule"], s["line"], s["actual"]) for s in by_path["tests/test_refund.py"]["skips"]] == [
        ("goodfence-test-skip-added", 5, "@ pytest . m\u00aark . skip"),
    ]
    if sys.version_info >= (3, 12):
        assert by_path["ctrl.py"]["token_count"] == 0

    # Guarded 2000-term BinOp & 250-deep IfExp succeed without python-parse-cap
    cfg = GoodfenceConfig(layer_rules=(LayerRule("r1", ("python",), ("p/**",), (), ("z/**",), (), True, "no"),))
    _, layered = collect_facts(files={"p/d.py": deep, "p/i.py": deep_if}, langs="python", config=cfg)
    assert all(r["errors"] == [] and len(r["functions"]) == 1 for r in layered)


def test_i3_d_python_skip_oracle():
    files = {
        "tests/test_d2_paren.py": b"import pytest\ndef test_a(): (pytest.skip)('x')\n",
        "tests/test_d2_super.py": b"import unittest\nclass C(unittest.TestCase):\n    def test_a(self): super().skipTest('x')\n",
        "tests/test_d2_exc.py": b"import pytest\ndef test_a(): raise pytest.skip.Exception('x')\n",
        "tests/test_d2_ref.py": b"import pytest\nx = pytest.skip\ny = pytest.skip.Exception\n",
        "tests/test_d7_ann.py": b"import pytest\n@pytest.mark.skip\nclass S:\n    test_live: object = lambda self: None\n",
        "tests/test_d7_inh.py": b"import pytest\n@pytest.mark.skip\nclass S:\n    def test_a(self): pass\nclass Sub(S):\n    def test_b(self): pass\n",
        "tests/test_d7_setup.py": b"import unittest\nclass C(unittest.TestCase):\n    def setUp(self): self.skipTest('x')\n    def test_a(self): pass\n",
        "tests/test_d7_mod.py": b"import pytest\npytest.skip('x', allow_module_level=True)\ndef test_a(): pass\n",
    }
    _, recs = collect_facts(files=files, langs="python", detector="goodfence/2")
    by_path = {r["path"]: r for r in recs}
    for rel in ("tests/test_d2_paren.py", "tests/test_d2_super.py", "tests/test_d2_exc.py",
                "tests/test_d7_ann.py", "tests/test_d7_inh.py", "tests/test_d7_setup.py", "tests/test_d7_mod.py"):
        assert [s["rule"] for s in by_path[rel]["skips"]] == ["goodfence-test-skip-added"], rel
    assert by_path["tests/test_d2_ref.py"]["skips"] == []


def run():
    if sys.implementation.name != "cpython" or sys.version_info[:2] != (3, 14) or unicodedata.unidata_version != "16.0.0" or not __debug__:
        raise SystemExit(2)
    warnings.simplefilter("ignore", SyntaxWarning)
    test_shrinker_keeps_trigger()
    exe = build()
    assert subprocess.run([exe, "goodfence/1"], input=b'["x.py", false, []]\n').returncode == 2
    real = {
        p.relative_to(ROOT).as_posix(): p.read_bytes()
        for d in ["src/goodfence", "tests"]
        for p in sorted((ROOT / d).rglob("*.py"))
    }
    assert sum(p.startswith("src/") for p in real) >= 95
    files, skips = read_only_by_native()
    for row in project(native(exe, files), files):
        assert row["errors"] == [] and [f["symbol"] for f in row["functions"]] == ["::f"], row
        assert [s["rule"] for s in row["skips"]] == skips.get(row["path"], []), row
    for label, files in [
        ("repository", real),
        # Exercise bodies even for files the oracle ordinarily classifies as tests.
        (
            "test sources as production",
            {
                f"fixture{i}.py": data
                for i, (path, data) in enumerate(real.items())
                if path.startswith("tests/")
            },
        ),
        ("adversarial", adversarial()),
        ("Y-01..Y-05", audit_regressions()),
        ("grammar", dict(grammar(200))),
        ("mutations", dict(mutations(4800))),
    ]:
        errors = list(differences(exe, files))
        print(label, len(files), "files,", len(errors), "differences")
        if errors:
            for p, key, a, b in errors[:10]:
                print(p, key, str(a)[:200], str(b)[:200])
            path, field, _, _ = errors[0]

            def fails(data):
                first = next(differences(exe, {path: data}), None)
                return first and first[:2] == (path, field)

            data = files[path]
            if fails(data):
                data = shrink(data, fails)
            raise AssertionError((SEED, path, field, data[:500]))


if __name__ == "__main__":
    run()
