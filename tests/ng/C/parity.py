"""Run against the native binary with python3 -I -S -B parity.py DRIVER."""
import contextlib
from datetime import date
import io
import json
from pathlib import Path
import random
import subprocess
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import oracle
sys.path.insert(0, str(HERE.parent / "F"))
from cfamily_cases import make_rs, mutated_case
from goodfence.facts import dump_facts_jsonl
from goodfence.policy import evaluate_policy_check
from goodfence.sarif import _emit_check_result

DRIVER = Path(sys.argv[1]).resolve()
DAY = "2026-12-14"


def run(root, *args):
    return subprocess.run([DRIVER, *args, "--root", root], capture_output=True, timeout=30)


def ddmin(seq, fails):
    width = len(seq) // 2 or 1
    while width:
        for i in range(0, len(seq), width):
            subset = seq[:i] + seq[i+width:]
            if fails(subset):
                seq = subset
                break
        else:
            width //= 2
    return seq


def streams(files, workers):
    with TemporaryDirectory() as folder:
        for path, text in files.items():
            dest = Path(folder) / path
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(text if isinstance(text, bytes) else text.encode())
        p = run(folder, "facts", "--jsonl", "--workers", str(workers))
        expected = dump_facts_jsonl(files=files, repo_mode="team").encode()
        if p.returncode:
            return "exit", expected, p.stderr
        if expected == p.stdout:
            return None, expected, p.stdout
        for a, b in zip(expected.splitlines(), p.stdout.splitlines()):
            if a != b:
                x, y = json.loads(a), json.loads(b)
                for k in sorted(x.keys() | y.keys()):
                    if x.get(k) != y.get(k):
                        return k, expected, p.stdout
        return "encoding", expected, p.stdout


def check_facts(files, workers=2):
    field = streams(files, workers)[0]
    if field is None:
        return
    fails = lambda fs: streams(fs, workers)[0] == field
    minimal = dict(ddmin(list(files.items()), lambda rows: fails(dict(rows))))
    for path, data in minimal.items():
        minimal[path] = ddmin(data, lambda text: fails({**minimal, path: text}))
    _, a, b = streams(minimal, workers)
    raise AssertionError(dict(seed=oracle.SEED, python=sys.version, field=field,
                              files=minimal, oracle=a, native=b))


def synthetic_cases(n):
    rng = random.Random(oracle.SEED)
    for ext, template in [
        ("py", "def f{n}(x):\n    return x + {k}\n"),
        ("ts", 'export function f{n}(x: number) {{ return x + {k}; }}\n'),
        ("tsx", 'export function f{n}(x: number) {{ return x + {k}; }}\n'),
        ("rs", "fn f{n}(x: i32) -> i32 {{ x + {k} }}\n"),
        ("cpp", "int f{n}(int x) {{ return x + {k}; }}\n"),
        ("cs", "class C{n} {{ int F(int x) {{ return x + {k}; }} }}\n"),
        ("swift", "func f{n}(_ x: Int) -> Int {{ return x + {k} }}\n"),
        ("kt", "fun f{n}(x: Int): Int {{ return x + {k} }}\n"),
    ]:
        for start in range(0, n, 100):
            files = {}
            for i in range(start, min(start+100, n)):
                text = template.format(n=i, k=rng.randrange(10**7))
                if i % 2:
                    if "--truncate" in sys.argv:
                        text = text[:rng.randrange(len(text))]
                    else:
                        text = text.replace("+", rng.choice(["-", "*", "/"]))
                if rng.randrange(2):
                    text = text.replace("\n", "\r\n")
                files[f"sample{i}.{ext}"] = text
            check_facts(files)
        print(ext, n, flush=True)


def prospective(root, git, tree):
    """Exercise CI through the joined dispatcher, even with the seed extractors."""
    lock = "version=4\n[[package]]\nname='helper'\nversion='1.0.0'\n"
    baseline = oracle.format_baseline_toml([], {}, {})

    def commit(parent=None, *, grant=True, readme="base", body=lock, extra="base"):
        cfg = "[lockfiles.cargo]\nenabled=true\nallow_new_packages=" + str(grant).lower() + "\n"
        files = {".goodfence": {"baseline.toml": baseline, "config.toml": cfg},
                 "Cargo.lock": body, "README.md": readme, "notes.txt": extra}
        return git("commit-tree", tree(files), *(["-p", parent] if parent else []), data="fixture")

    def compare(target, head, expected):
        git("update-ref", "HEAD", head)
        native = run(root, "check", "--json", "--ci", "--target", target, "--as-of", DAY)
        reference = evaluate_policy_check(root, None, target_ref=target, ci_mode=True,
                                          as_of=date.fromisoformat(DAY))
        if expected == 2:
            assert reference.fatal_error and native.returncode == 2, (reference, native)
            return
        assert not reference.fatal_error, reference
        rules = sorted(f.rule for f in reference.findings if f.severity == "HARD FAIL")
        assert native.returncode == int(bool(rules)) == expected, (reference, native)
        result = json.loads(native.stdout)
        assert sorted(f["rule"] for f in result["findings"]) == rules, (reference, native)
        assert result["policy_digest"] == reference.policy_digest, (reference, native)

    base = commit()
    target = commit(base, grant=False, readme="target")
    head = commit(base, extra="head")
    added = lock + "[[package]]\nname='new'\nversion='1.0.0'\n"
    compare(base, target, 0)  # fast-forward with a tightening and README edit
    compare(target, head, 0)  # the target's policy survives in the prospective tree
    compare(target, commit(base, readme="conflict"), 2)
    compare(target, commit(target, readme="looser"), 1)
    compare(base, commit(base, body=added), 0)
    compare(target, commit(base, body=added), 1)
    compare(target, commit(base, body=lock.replace("1.0.0", "1.0.1")), 1)
    compare(base, commit(base, body="[[broken"), 1)
    print("CI merge and Cargo parity passed")


def rust_alignment(root, git, tree):
    """Check weighted alignment, seed cutoffs and exact collapse after real extraction."""
    empty = oracle.format_baseline_toml([], {}, {})
    for count, exact in [(1, False), (2, False), (16, False), (17, False), (17, True)]:
        source = "".join(make_rs(f"sample_{i}", None if exact else i) for i in range(count))
        files = {"src/near.rs": source}
        families = oracle.detect_clones(oracle.scan_files(files).functions)
        assert bool(families) == (exact or count in (2, 16))
        rows = {".goodfence": {"baseline.toml": empty}, "src": {"near.rs": source}}
        head = git("commit-tree", tree(rows), data="Rust alignment")
        git("update-ref", "HEAD", head)
        p = run(root, "check", "--json", "--ci", "--target", head)
        assert p.returncode == int(bool(families)), p
        observed = {f["symbol"]: f["actual"] for f in json.loads(p.stdout)["findings"]
                    if f["rule"] == "goodfence-clone-new"}
        assert observed == {f.id: f"{f.tokens} tokens ({len(f.members)} fns)" for f in families}, observed
        print("Rust", "exact" if exact else "near", count, observed)


def extractor_cases(root, git, tree):
    """Exercise both lanes through facts/1 in addition to their raw FileFacts bridges."""
    import warnings
    sys.path.insert(0, str(HERE.parent / "Y"))
    import test_python_v2_parity as python_cases

    with warnings.catch_warnings():
        warnings.simplefilter("ignore", SyntaxWarning)
        for files in [python_cases.adversarial(), python_cases.audit_regressions(),
                      dict(python_cases.grammar(200)), dict(python_cases.mutations(4800))]:
            check_facts(files)
            print("Python CLI parity", len(files))
    rng = random.Random(oracle.SEED)
    for lang in ("rust", "wgsl", "c", "cpp", "csharp", "swift", "kotlin", "jsts"):
        files = dict(mutated_case(rng, lang, i) for i in range(200))
        if lang == "wgsl":
            # Opt-in shader language. Build the config as an in-memory Git fixture.
            rows = {".goodfence": {"config.toml": 'languages=["wgsl"]\n'},
                    "gen": {Path(k).name: v for k, v in files.items()}}
            head = git("commit-tree", tree(rows), data="shader parity")
            git("update-ref", "HEAD", head)
            p = run(root, "facts", "--tree", head, "--jsonl", "--workers", "2")
            assert p.returncode == 0, p.stderr
            expected = dump_facts_jsonl(files=files, langs=["wgsl"], repo_mode="team")
            assert p.stdout == expected.encode(), lang
        else:
            check_facts(files)
        print(lang, "CLI parity", len(files))


def historical_alignment(root, git, tree):
    """Compare committed motion snapshots and a byte-preserving rename via the release CLI."""
    vectors = json.loads((HERE / "oracle.json").read_bytes())
    old = oracle.historical("7eefc560^", oracle.OLD)
    new = oracle.historical("68c03f33", oracle.NEW)
    assert new == oracle.historical("7eefc560", oracle.NEW)
    empty = oracle.format_baseline_toml([], {}, {})

    def commit(path, body, baseline, parent=None):
        files = {".goodfence": {"baseline.toml": baseline}}
        row = files
        for name in path.split("/")[:-1]:
            row = row.setdefault(name, {})
        row["motion.py"] = body
        return git("commit-tree", tree(files), *(["-p", parent] if parent else []), data="motion")

    def inspect(target, head, family):
        git("update-ref", "HEAD", head)
        opts = ["--ci", "--target", target, "--as-of", DAY]
        result = run(root, "check", "--format", "json", *opts)
        assert result.returncode == 1, result
        rows = json.loads(result.stdout)["findings"]
        assert any(f["rule"] == "goodfence-clone-new" and f["symbol"] == family
                   and f["actual"] == "201 tokens (2 fns)" for f in rows), rows
        print("motion check", family, "201 tokens")
        return opts

    start = commit(oracle.OLD, old, empty)
    inspect(start, start, "cf-9941c386")
    base = commit(oracle.OLD, old, vectors["initial"], start)
    changed = commit(oracle.NEW, new, vectors["initial"], base)
    opts = inspect(base, changed, "cf-6d62d612")
    refused = run(root, "rekey", "--preview", *opts)
    assert refused.returncode == 2 and b"no unique content-preserving move" in refused.stderr, refused
    pure = commit(oracle.NEW, old, vectors["initial"], base)
    git("update-ref", "HEAD", pure)

    def snapshot():
        return {p: (p.stat().st_mtime_ns, p.stat().st_size) for p in root.rglob("*")}

    before = snapshot()
    preview = run(root, "rekey", "--preview", *opts)
    assert preview.returncode == 0 and preview.stdout == vectors["preview"].encode(), preview
    result = run(root, "rekey", "--preview", "--json", *opts)
    assert result.returncode == 0 and snapshot() == before, result
    data = json.loads(result.stdout)
    assert data["baseline"] == vectors["preview"]
    family, = data["families"]
    assert family["id"] == "cf-6d62d612" and family["tokens"] == 201
    print("motion rekey: changed body refused, write-free rename matches oracle", family)


def immutable(root, tach_tool=None):
    # Write objects only in an isolated test Git database. No checkout or hooks.
    def git(*args, data=""):
        return subprocess.check_output(["git", "-C", root, "-c", "user.name=Fixture",
                                        "-c", "user.email=test@example.invalid", *args],
                                       input=data if isinstance(data, bytes) else data.encode(), timeout=30).decode().strip()

    def tree(rows):
        entries = []
        for name, item in rows.items():
            if isinstance(item, dict):
                desc = "040000 tree " + tree(item)
            else:
                desc = "100644 blob " + git("hash-object", "-w", "--stdin", data=item)
            entries.append(desc + "\t" + name + "\n")
        return git("mktree", data="".join(entries))

    git("init", "-q", "-b", "main")
    git("read-tree", "--empty")
    if "--r2" in sys.argv:
        return prospective(root, git, tree)
    if tach_tool:
        from bench_test import controls

        def native(planted):
            config = oracle.CONFIG.replace('from=["**"]', 'from=["left.py"]').replace(
                'to=["**"]', 'to=["right.py"]')
            files = {".goodfence": {"baseline.toml":oracle.format_baseline_toml([], {}, {}),
                                    "config.toml":config}}
            for path in ("left.py", "right.py", "shared.py", "tach.toml"):
                files[path] = (root / path).read_text()
            head = git("commit-tree", tree(files), data="control")
            git("update-ref", "HEAD", head)
            result = run(root, "check", "--json", "--ci", "--target", head,
                         "--no-cache", "--as-of", DAY, "--workers", "1")
            assert result.returncode == int(planted), result
            edges = set()
            for finding in json.loads(result.stdout)["findings"]:
                assert finding["rule"] == "goodfence-layer-forbidden", finding
                _, _, source, kind, target = json.loads(finding["symbol"])
                assert kind == "path"
                edges.add((source, target))
            return edges

        controls(root, tach_tool, native)
        return
    historical_alignment(root, git, tree)
    rust_alignment(root, git, tree)
    if "--nightly" in sys.argv:
        extractor_cases(root, git, tree)
    parent = None
    for case in ["x", "y", "unrelated", "cycle"]:
        pkg = "x" if case == "x" else "y"
        files = {".goodfence": {"baseline.toml": oracle.package(pkg), "config.toml": oracle.CONFIG},
                 pkg: {"__init__.py": "from . import mod\n" if case == "cycle" else "",
                       "mod.py": "from . import *\n# noqa\n"}}
        if case in ("unrelated", "cycle"):
            files["README"] = "change\n"
        head = git("commit-tree", tree(files), *(["-p", parent] if parent else []), data="fixture")
        git("update-ref", "HEAD", head)
        if parent:
            opts = ["--target", parent, "--as-of", DAY, "--ci", "--no-cache"]
            if case == "y":
                preview = run(root, "rekey", "--preview", *opts)
                assert preview.stdout == oracle.package("y").encode(), preview
            p = run(root, "check", "--json", *opts)
            out = evaluate_policy_check(root, None, target_ref=parent, ci_mode=True,
                                        as_of=date.fromisoformat(DAY))
            assert not out.fatal_error, out
            with contextlib.redirect_stdout(io.StringIO()) as buf:
                code = _emit_check_result(out.findings, out.waived_notes, out.advisory_banner,
                    notices=out.notices, mode=out.mode, policy_digest=out.policy_digest,
                    meta=out.meta, as_json=True)
            assert p.returncode == code == int(case == "cycle"), (case, p, buf.getvalue())
            assert p.stdout == buf.getvalue().encode(), (case, p.stdout, buf.getvalue())
            print(case, "check JSON matched")
        parent = head


if __name__ == "__main__":
    if "--r2" in sys.argv:
        with TemporaryDirectory() as name:
            immutable(Path(name))
        sys.exit(0)
    for case in json.loads((HERE / "oracle.json").read_bytes())["streams"].values():
        for workers in [1, 2, 4]:
            check_facts(case["files"], workers)
    for rev, path in [("7eefc560^", oracle.OLD), ("68c03f33", oracle.NEW)]:
        check_facts({path: oracle.historical(rev, path)})
    with TemporaryDirectory() as name:
        immutable(Path(name))
    if "--tach" in sys.argv:
        with TemporaryDirectory() as name:
            immutable(Path(name), Path(sys.argv[sys.argv.index("--tach") + 1]).resolve())
    check_facts(json.loads((HERE / "truncation.json").read_bytes())["files"])
    synthetic_cases(10000 if "--nightly" in sys.argv else 200)
