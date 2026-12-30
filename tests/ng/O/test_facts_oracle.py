"""Parity oracle, multi-language corpus determinism, and compensating-mutant tests for `facts/1`."""

from __future__ import annotations

from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import corpus_runner as runner

from goodfence.clones import detect_clones
from goodfence.facts import (
    FACTS_SCHEMA_VERSION,
    compare_fact_streams,
    dump_facts_jsonl,
    run_facts_cli,
)
from goodfence.langs.registry import scan_files
from goodfence.model import DETECTOR_VERSION, LEGACY_DETECTOR, Finding

REPO_ROOT = Path(__file__).resolve().parents[3]


def _parse_jsonl(stream: str) -> tuple[dict, dict[str, dict]]:
    rows = [json.loads(ln) for ln in stream.splitlines() if ln.strip()]
    return rows[0], {r["path"]: r for r in rows[1:]}


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, check=True)
    return proc.stdout.strip()


def test_synthetic_corpus_byte_for_byte_determinism_and_hash_seeds(tmp_path: Path) -> None:
    corpus = runner.build_synthetic_corpus(tmp_path / "corpus", include_layers=True)
    stream, reports = runner.run_determinism_check(corpus, repeats=3)
    assert all(r.equal for r in reports)

    rc1, out1, err1 = runner.run_blackbox_cli(corpus, hash_seed="1")
    rc2, out2, err2 = runner.run_blackbox_cli(corpus, hash_seed="42")
    rc3, out3, err3 = runner.run_blackbox_cli(corpus, hash_seed="987654")
    assert (rc1, rc2, rc3) == (0, 0, 0), (err1, err2, err3)
    assert out1 == stream == out2 == out3

    header, by_path = _parse_jsonl(stream)
    assert header["schema"] == FACTS_SCHEMA_VERSION == "facts/1"
    assert header["python_version"] == ".".join(map(str, sys.version_info[:3]))
    assert header["detector_version"] == DETECTOR_VERSION == "goodfence/2"
    assert header["repo_mode"] == "team"
    assert header["file_count"] == len(by_path)

    paths = [json.loads(ln)["path"] for ln in stream.splitlines()[1:]]
    assert paths == sorted(paths, key=lambda p: p.encode("utf-8", "surrogateescape"))

    langs_seen = {rec["language"] for rec in by_path.values()}
    assert {"rust", "python", "jsts", "cpp", "csharp", "wgsl", "swift", "kotlin"}.issubset(langs_seen)


def test_synthetic_corpus_extracts_all_d3_language_facts(tmp_path: Path) -> None:
    corpus = runner.build_synthetic_corpus(tmp_path / "corpus", include_layers=True)
    stream = dump_facts_jsonl(corpus)
    _, by_path = _parse_jsonl(stream)

    # Roles & exact raw-byte SHA-256
    assert by_path["crates/core/Cargo.toml"]["role"] == "manifest"
    assert by_path["crates/core/src/lib.rs"]["role"] == "production"
    assert by_path["crates/core/tests/integration_test.rs"]["role"] == "test"
    assert by_path["tests/test_py_skips.py"]["role"] == "test"
    for rel in ("pypkg/pep263_latin1.py", "pypkg/bare_cr.py", "crates/core/src/lib.rs"):
        assert by_path[rel]["content_sha256"] == sha256((corpus / rel).read_bytes()).hexdigest()

    # Python: PEP 263 cookie decoded cleanly, bare CR flagged, combining marks & parse-error recovery
    latin1 = by_path["pypkg/pep263_latin1.py"]
    assert latin1["errors"] == []
    assert [f["symbol"] for f in latin1["functions"]] == ["::label"]

    bare_cr = by_path["pypkg/bare_cr.py"]
    assert any(s["rule"] == "goodfence-bare-cr" for s in bare_cr["skips"])
    assert [f["symbol"] for f in bare_cr["functions"]] == ["::cr_fn"]

    comb = by_path["pypkg/combining.py"]
    assert comb["errors"] == []
    assert comb["functions"][0]["symbol"] == "::accent_sum"
    assert comb["functions"][0]["end_line"] >= comb["functions"][0]["start_line"]

    syn_err = by_path["pypkg/syntax_err.py"]
    assert any(e["cause"] == "parse-skipped" for e in syn_err["errors"])
    assert any(s["kind"] == "# noqa" and "E999" in s["lint"] for s in syn_err["suppressions"])

    # Python 3.12+ PEP 701 nested quotes vs Python 3.11 syntax error
    pep701 = by_path["pypkg/pep701_nested.py"]
    if sys.version_info >= (3, 12):
        assert pep701["errors"] == []
        assert [f["symbol"] for f in pep701["functions"]] == ["::nested_fstring"]
    else:
        assert any(e["cause"] == "parse-skipped" for e in pep701["errors"])

    # Python FSTRING_MIDDLE skip exemption: unjustified skip caught, f-string reproducer exempted
    py_skips = by_path["tests/test_py_skips.py"]["skips"]
    assert len(py_skips) == 1
    assert py_skips[0]["rule"] == "goodfence-test-skip-added"
    assert py_skips[0]["line"] == 4

    # Python goodfence/2 vs goodfence/1 detector weight difference
    v1_stream = dump_facts_jsonl(corpus, detector=LEGACY_DETECTOR)
    _, by_path_v1 = _parse_jsonl(v1_stream)
    f_v2 = by_path["pypkg/fstrings.py"]["functions"][0]
    f_v1 = by_path_v1["pypkg/fstrings.py"]["functions"][0]
    assert f_v2["clone_weight"] != f_v1["clone_weight"] or f_v2["body_digest"] != f_v1["body_digest"]

    # Layer edges (resolved & unresolved) and module imports across Python, Rust, JS/TS
    assert any(e["rule"] == "py-core-no-util" and e["kind"] == "path" and e["target"] == "pypkg/util.py"
               for e in by_path["pypkg/core.py"]["edges"])
    assert any(e["rule"] == "rs-lib-no-helper" and e["kind"] == "path"
               for e in by_path["crates/core/src/lib.rs"]["edges"])
    js_edges = by_path["web/src/index.ts"]["edges"]
    assert any(e["rule"] == "jsts-index-no-dep" and e["kind"] == "path" for e in js_edges)
    assert any(e["rule"] == "jsts-index-no-dep" and e["kind"] == "unresolved" for e in js_edges)
    assert by_path["web/src/index.ts"]["suppressions"]
    assert len(by_path["web/src/app.test.ts"]["skips"]) == 2

    # C/C++, C#, WGSL/WESL, Swift, Kotlin facts
    assert by_path["native/core.cpp"]["imports"]
    assert by_path["native/core.cpp"]["suppressions"]
    assert len(by_path["native/core_test.cpp"]["skips"]) == 2
    assert by_path["dotnet/Service.cs"]["imports"]
    assert by_path["dotnet/Service.cs"]["suppressions"]
    assert len(by_path["dotnet/ServiceTests.cs"]["skips"]) == 1
    assert by_path["shaders/common.wgsl"]["suppressions"]
    assert by_path["shaders/main.wesl"]["functions"]
    assert by_path["Sources/App/Main.swift"]["imports"]
    assert by_path["Sources/Core/Util.swift"]["suppressions"]
    assert len(by_path["Sources/App/MainTests.swift"]["skips"]) == 1
    assert by_path["android/App.kt"]["imports"]
    assert by_path["android/Dep.kt"]["suppressions"]
    assert len(by_path["android/AppTest.kt"]["skips"]) == 1


def test_clone_16_vs_17_near_and_exact_boundary(tmp_path: Path) -> None:
    corpus = runner.build_synthetic_corpus(tmp_path / "corpus", include_layers=False)
    stream = dump_facts_jsonl(corpus)
    _, by_path = _parse_jsonl(stream)

    exact17 = by_path["clones/exact17.py"]["functions"]
    near16 = by_path["clones/near16.py"]["functions"]
    near17 = by_path["clones/near17.py"]["functions"]
    assert len(exact17) == 17 and len({f["body_digest"] for f in exact17}) == 1
    assert len(near16) == 16 and len({f["body_digest"] for f in near16}) == 16
    assert len(near17) == 17 and len({f["body_digest"] for f in near17}) == 17

    # Verify detect_clones behavior on each file independently:
    # exact17 collapses 17 identical copies; near16 hits freq<=16; near17 exceeds freq>16 cutoff.
    for rel, expected_families in (("clones/exact17.py", 1), ("clones/near16.py", 1), ("clones/near17.py", 0)):
        snap = scan_files({rel: (corpus / rel).read_text(encoding="utf-8")}, ["python"])
        fams = detect_clones(snap.functions, detector=DETECTOR_VERSION)
        assert len(fams) == expected_families, f"{rel}: got {fams}"
        if rel == "clones/exact17.py":
            assert len(fams[0].members) == 17
        elif rel == "clones/near16.py":
            assert len(fams[0].members) == 16


def test_real_goodfence_source_tree_determinism() -> None:
    src_dir = REPO_ROOT / "src" / "goodfence"
    s1, reports = runner.run_determinism_check(src_dir, repeats=2)
    assert reports[0].equal
    hdr, files = _parse_jsonl(s1)
    assert hdr["file_count"] >= 90
    assert "facts.py" in files
    assert files["facts.py"]["language"] == "python"
    assert files["facts.py"]["role"] == "production"

    # Full git HEAD tree with all 21 layer rules active (clean repo: 0 forbidden edges, rich module imports)
    h1, h_reports = runner.run_determinism_check(REPO_ROOT, repeats=2, tree_oid="HEAD")
    assert h_reports[0].equal
    h_hdr, h_files = _parse_jsonl(h1)
    assert h_hdr["file_count"] >= 150
    assert any(rec["imports"] for rec in h_files.values())


def test_optional_blackbox_bundle_fields_and_cli(tmp_path: Path) -> None:
    repo = tmp_path / "gitrepo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.email", "oracle@example.com")
    _git(repo, "config", "user.name", "Oracle")
    (repo / "pkg").mkdir()
    (repo / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "pkg" / "a.py").write_text("def alpha(x):\n    return x + 1\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base")
    base_oid = _git(repo, "rev-parse", "HEAD")

    (repo / "pkg" / "b.py").write_text("from pkg.a import alpha\ndef beta(x):\n    return alpha(x) * 2\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "add b")

    lease_dir = tmp_path / "lease_box"
    lease_dir.mkdir(mode=0o700)
    lease_dir.chmod(0o700)
    lease_file = lease_dir / "lease.toml"
    lease_file.write_text(f'schema = 1\nbase = "{base_oid}"\nallow_globs = ["pkg/**"]\n', encoding="utf-8")
    lease_file.chmod(0o600)

    out_path = tmp_path / "facts.jsonl"
    rc = run_facts_cli([
        "--root", str(repo), "--jsonl", "--target", base_oid,
        "--lease", str(lease_file), "--review-dry-run", "--output", str(out_path),
    ])
    assert rc == 0
    stream = out_path.read_text(encoding="utf-8")
    hdr, _ = _parse_jsonl(stream)
    assert hdr["touched_set"] == ["pkg/b.py"]
    assert hdr["exit_code"] == 0
    assert len(hdr["review_dry_run"]["digest"]) == 64
    assert hdr["review_dry_run"]["omissions"] == []

    # `--compare` succeeds on identical stream and exits 1 on mutated reference
    assert run_facts_cli([
        "--root", str(repo), "--jsonl", "--target", base_oid,
        "--lease", str(lease_file), "--review-dry-run", "--compare", str(out_path),
    ]) == 0
    mutated = runner.mutate_jsonl(stream, lambda h, _r: h.__setitem__("exit_code", 1))
    bad_ref = tmp_path / "bad.jsonl"
    bad_ref.write_text(mutated, encoding="utf-8")
    assert run_facts_cli([
        "--root", str(repo), "--jsonl", "--target", base_oid,
        "--lease", str(lease_file), "--review-dry-run", "--compare", str(bad_ref),
    ]) == 1

    # Direct API bundle normalization for findings
    f_stream = dump_facts_jsonl(
        files={"a.py": "def f():\n    return 1\n"},
        touched_set=["b.py", "a.py", "a.py"],
        findings=[Finding("WARN", "goodfence-file-size-warn", "a.py", 1, "a.py", "<= 1200", "1201")],
        exit_code=0,
        review_dry_run={"digest": "0" * 64, "omissions": [{"path": "z.bin", "reason": "binary"}]},
    )
    fhdr, _ = _parse_jsonl(f_stream)
    assert fhdr["touched_set"] == ["a.py", "b.py"]
    assert len(fhdr["findings"]) == 1 and fhdr["findings"][0]["rule"] == "goodfence-file-size-warn"
    assert fhdr["review_dry_run"]["omissions"] == [{"path": "z.bin", "reason": "binary"}]


def test_negative_control_compensating_mutants_always_caught() -> None:
    files = {
        "pkg/__init__.py": "",
        "pkg/mod_a.py": (
            "from pkg.mod_c import helper\n"
            "def fn_a(x, y, z):\n"
            "    v = helper(x) + y * 2 + z * 3\n"
            "    return v + x + y\n"
        ),
        "pkg/mod_b.py": (
            "def fn_b(x, y, z):\n"
            "    w = x * 4 + y * 5 + z * 6\n"
            "    return w - x - y\n"
        ),
        "pkg/mod_c.py": "def helper(v):\n    return v + 1\n",
    }
    base = dump_facts_jsonl(files=files)

    # Mutant 1: swap 1 import from mod_a to mod_b (total import count across repo stays identical = 1!)
    def swap_import(_hdr: dict, recs: list[dict]) -> None:
        by_p = {r["path"]: r for r in recs}
        imp = by_p["pkg/mod_a.py"]["imports"].pop()
        by_p["pkg/mod_b.py"]["imports"].append(imp)

    mut_imp = runner.mutate_jsonl(base, swap_import)
    rep_imp = compare_fact_streams(base, mut_imp)
    assert not rep_imp.equal
    assert {(m.scope, m.path, m.field) for m in rep_imp.mismatches} == {
        ("file", "pkg/mod_a.py", "imports"),
        ("file", "pkg/mod_b.py", "imports"),
    }

    # Mutant 2: shift clone_weight by +1 on mod_a and -1 on mod_b (total clone weight across repo identical!)
    def swap_weight(_hdr: dict, recs: list[dict]) -> None:
        by_p = {r["path"]: r for r in recs}
        by_p["pkg/mod_a.py"]["functions"][0]["clone_weight"] += 1
        by_p["pkg/mod_b.py"]["functions"][0]["clone_weight"] -= 1

    mut_w = runner.mutate_jsonl(base, swap_weight)
    rep_w = compare_fact_streams(base, mut_w)
    assert not rep_w.equal
    assert {(m.scope, m.path, m.field) for m in rep_w.mismatches} == {
        ("file", "pkg/mod_a.py", "functions"),
        ("file", "pkg/mod_b.py", "functions"),
    }

    # Mutant 3: header python_version mismatch caught unless ignore_python_version=True
    mut_py = runner.mutate_jsonl(base, lambda h, _r: h.__setitem__("python_version", "3.11.0"))
    rep_strict = compare_fact_streams(base, mut_py)
    assert not rep_strict.equal and rep_strict.first.field == "python_version"
    assert compare_fact_streams(base, mut_py, ignore_python_version=True).equal

    # Mutant 4: unsorted paths caught by stream validator
    def reverse_paths(_hdr: dict, recs: list[dict]) -> None:
        recs.reverse()

    mut_order = runner.mutate_jsonl(base, reverse_paths)
    rep_order = compare_fact_streams(base, mut_order)
    assert not rep_order.equal
    assert any(m.field == "unsorted_path_rhs" for m in rep_order.mismatches)


def test_negative_control_compensating_suppressions_skips_and_bundle_mutants() -> None:
    files = {
        "pkg/__init__.py": "",
        "pkg/a.py": "x = 1  # noqa: F401\ndef f(v):\n    return v + 1\n",
        "pkg/b.py": "def g(v):\n    return v + 2\n",
        "tests/test_a.py": "import pytest\n@pytest.mark.skip\ndef test_one():\n    assert True\n",
        "tests/test_b.py": "def test_two():\n    assert True\n",
    }
    base = dump_facts_jsonl(
        files=files,
        touched_set=["pkg/a.py"],
        exit_code=0,
        review_dry_run={"digest": "a" * 64, "omissions": []},
    )

    # Swap 1 suppression between pkg/a.py and pkg/b.py (total suppression count stays 1!)
    def swap_supp(_hdr: dict, recs: list[dict]) -> None:
        by_p = {r["path"]: r for r in recs}
        hit = by_p["pkg/a.py"]["suppressions"].pop()
        by_p["pkg/b.py"]["suppressions"].append(hit)

    rep_supp = compare_fact_streams(base, runner.mutate_jsonl(base, swap_supp))
    assert not rep_supp.equal
    assert {(m.scope, m.path, m.field) for m in rep_supp.mismatches} == {
        ("file", "pkg/a.py", "suppressions"),
        ("file", "pkg/b.py", "suppressions"),
    }

    # Swap 1 skip between tests/test_a.py and tests/test_b.py (total skip count stays 1!)
    def swap_skip(_hdr: dict, recs: list[dict]) -> None:
        by_p = {r["path"]: r for r in recs}
        sk = by_p["tests/test_a.py"]["skips"].pop()
        by_p["tests/test_b.py"]["skips"].append(sk)

    rep_skip = compare_fact_streams(base, runner.mutate_jsonl(base, swap_skip))
    assert not rep_skip.equal
    assert {(m.scope, m.path, m.field) for m in rep_skip.mismatches} == {
        ("file", "tests/test_a.py", "skips"),
        ("file", "tests/test_b.py", "skips"),
    }

    # Mutate review_dry_run digest & schema version
    mut_bundle = runner.mutate_jsonl(base, lambda h, _r: h["review_dry_run"].__setitem__("digest", "b" * 64))
    rep_bundle = compare_fact_streams(base, mut_bundle)
    assert not rep_bundle.equal and rep_bundle.first.scope == "bundle" and rep_bundle.first.field == "review_dry_run"

    mut_schema = runner.mutate_jsonl(base, lambda h, _r: h.__setitem__("schema", "facts/999"))
    rep_schema = compare_fact_streams(base, mut_schema)
    assert not rep_schema.equal and rep_schema.first.scope == "header" and rep_schema.first.field == "schema"


def test_cli_check_bundle_captures_findings_and_exit_code(tmp_path: Path) -> None:
    from goodfence.bootstrap import cmd_init

    repo = tmp_path / "checked_repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.email", "oracle@example.com")
    _git(repo, "config", "user.name", "Oracle")
    (repo / "pkg").mkdir()
    (repo / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "pkg" / "core.py").write_text("def run(x):\n    return x + 1\n", encoding="utf-8")
    assert cmd_init(repo, cli_langs="python") == 0
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base")
    base_oid = _git(repo, "rev-parse", "HEAD")

    clean_out = tmp_path / "clean.jsonl"
    assert run_facts_cli(["--root", str(repo), "--jsonl", "--target", base_oid, "--check", "--output", str(clean_out)]) == 0
    clean_hdr, _ = _parse_jsonl(clean_out.read_text(encoding="utf-8"))
    assert clean_hdr["exit_code"] == 0
    assert clean_hdr["findings"] == []

    # Introduce an unjustified suppression -> check exit_code becomes 1 with exact finding captured
    (repo / "pkg" / "core.py").write_text("def run(x):\n    return x + 1  # noqa: E501\n", encoding="utf-8")
    fail_out = tmp_path / "fail.jsonl"
    assert run_facts_cli(["--root", str(repo), "--jsonl", "--target", base_oid, "--check", "--output", str(fail_out)]) == 0
    fail_hdr, _ = _parse_jsonl(fail_out.read_text(encoding="utf-8"))
    assert fail_hdr["exit_code"] == 1
    assert any(f["rule"] == "goodfence-suppression-grown" for f in fail_hdr["findings"])



def test_seeded_single_field_mutations(tmp_path):
    import random

    rng = random.Random(20261214)
    corpus = runner.build_synthetic_corpus(tmp_path / "inputs")
    stream = dump_facts_jsonl(corpus, findings=[{"rule": "fixture"}], exit_code=1, touched_set=["a.py"])
    assert compare_fact_streams(stream, stream).equal
    inputs = {p.relative_to(corpus).as_posix(): p.read_bytes() for p in corpus.rglob("*.py")}
    assert dump_facts_jsonl(files=inputs) == dump_facts_jsonl(files=dict(reversed(inputs.items())))
    fields = (
        "path", "role", "language", "content_sha256", "line_count", "token_count", "imports", "edges",
        "skips", "suppressions", "errors", "functions.symbol", "functions.start_line", "functions.end_line",
        "functions.clone_weight", "functions.body_digest", "functions.body_tokens", "functions.statement_count",
        "findings", "exit_code", "touched_set",
    )
    for field in fields:
        key, _, nested = field.partition(".")

        def mutate(header, rows):
            record = header if key in header else rng.choice([r for r in rows if r[key]])
            container, name = (rng.choice(record[key]), nested) if nested else (record, key)
            old = container[name]
            if isinstance(old, list):
                old.pop(rng.randrange(len(old)))
            elif isinstance(old, int):
                container[name] += 1
            elif name in ("content_sha256", "body_digest"):
                container[name] = ("0" if old[0] != "0" else "1") + old[1:]
            else:
                container[name] += "_changed"

        result = compare_fact_streams(stream, runner.mutate_jsonl(stream, mutate))
        assert not result.equal, field
        if key == "path":
            assert {"missing_in_rhs", "extra_in_rhs"} <= {m.field for m in result.mismatches}
        else:
            assert [m.field for m in result.mismatches] == [key], field


def test_planted_violations_through_public_cli(tmp_path):
    from goodfence.cli import main
    from tests._kit import git_commit_all, git_init_and_commit

    repo = tmp_path / "project"
    git_init_and_commit(repo, {
        ".goodfence/config.toml": (
            'schema=1\nmode="team"\ntarget="main"\nlanguages=["python"]\n'
            '[size]\nwarn_lines=100\nfail_lines=150\n'
            '[[layers.forbid]]\nid="no-util"\nlangs=["python"]\n'
            'from=["pkg/core.py"]\nto=["pkg/util.py"]\nreason="private API"\n'
        ),
        "pkg/__init__.py": "", "pkg/core.py": "value = 1\n", "pkg/util.py": "other = 2\n",
    })
    assert main(["init", "--root", str(repo)]) == 0
    base = git_commit_all(repo, "clean policy")

    def capture(seed):
        rc, stream, err = runner.run_blackbox_cli(repo, ["--target", base, "--check"], hash_seed=seed)
        assert rc == 0 and not err
        return stream

    clean = capture("1")
    header, _ = _parse_jsonl(clean)
    assert header["exit_code"] == 0 and header["findings"] == []
    reference = tmp_path / "other.jsonl"
    reference.write_text(runner.mutate_jsonl(clean, lambda h, _: h.update(schema="facts/2")))
    assert runner.run_blackbox_cli(repo, ["--target", base, "--check", "--compare", str(reference)])[0] == 2

    runner._write_files(repo, {
        "pkg/core.py": "from . import util  # noqa: F401\n",
        "pkg/util.py": "from . import core\n",
        "pkg/clones.py": "".join(runner._clone_block(name) for name in ("alpha", "beta", "gamma")),
        "tests/test_skip.py": "import pytest\n@pytest.mark.skip\ndef test_skip():\n    assert True\n",
        "pkg/large.py": "value = 1\n" * 151,
    })
    git_commit_all(repo, "plant six regressions")
    stream = capture("1")
    assert stream == capture("42") == capture("987654")
    header, files = _parse_jsonl(stream)
    assert header["exit_code"] == 1
    expected = {"clone-new", "cycle-new", "suppression-grown", "test-skip-added", "layer-forbidden", "file-size-limit"}
    assert {f["rule"] for f in header["findings"] if f["severity"] == "HARD FAIL"} == {
        "goodfence-" + name for name in expected
    }, header["findings"]
    assert files["pkg/core.py"]["edges"] and files["tests/test_skip.py"]["skips"]
    assert main(["check", "--root", str(repo), "--target", base]) == 1


@pytest.mark.parametrize("before,after", [
    ('"line_count":1', '"line_count":1.0'),
    ('"start_line":1', '"start_line":true'),
    ('"file_count":1', '"file_count":true'),
    ('"exit_code":0', '"exit_code":false'),
    ('"exit_code":0,', '"review_dry_run":null,"exit_code":0,'),
    ('"record":"file"', '"record": "file"'),
])
def test_exact_fact_values_and_presence(before, after):
    stream = dump_facts_jsonl(files={"a.py": "def f(): return 1\n"}, exit_code=0)
    assert before in stream
    report = compare_fact_streams(stream, stream.replace(before, after))
    assert not report.equal
    if "null" in after:
        assert report.first.field == "review_dry_run"


@pytest.mark.parametrize("before,after", [
    ('"schema":', '"extra":1,"schema":'),
    ('"path":', '"extra":null,"path":'),
    ('"line_count":1,', ''),
    ('"schema":', '"schema":"facts/0","schema":'),
    ('"start_line":', '"start_line":0,"start_line":'),
    *[('"line_count":1', f'"line_count":{value}') for value in ("NaN", "Infinity", "-Infinity")],
])
def test_invalid_fact_record_rejected_on_either_side(before, after):
    stream = dump_facts_jsonl(files={"a.py": "def f(): return 1\n"})
    invalid = stream.replace(before, after)
    assert invalid != stream
    for pair in ((invalid, stream), (stream, invalid), (invalid, invalid)):
        with pytest.raises(ValueError):
            compare_fact_streams(*pair)


@pytest.mark.parametrize("schema", ["facts/2", "facts/9"])
def test_matching_unknown_schemas_are_invalid(schema, tmp_path, monkeypatch):
    from goodfence import facts

    invalid = dump_facts_jsonl(files={}).replace("facts/1", schema)
    report = compare_fact_streams(invalid, invalid)
    assert not report.equal and report.first.field == "schema"
    path = tmp_path / "reference"
    path.write_text(invalid)
    monkeypatch.setattr(facts, "dump_facts_jsonl", lambda *a, **kw: invalid)
    assert run_facts_cli(["--compare", str(path)]) == 2


def test_non_utf8_paths_use_serialized_order():
    paths = ["z.py", "\udcff.py", "a.py"]
    stream = dump_facts_jsonl(files=dict.fromkeys(paths, "x=1\n"), touched_set=paths)
    header, files = _parse_jsonl(stream)
    assert list(files) == header["touched_set"] == ["./@bytes/ff2e7079", "a.py", "z.py"]
    assert compare_fact_streams(stream, stream).equal


def test_tree_lease_uses_candidate_instead_of_live_files(tmp_path):
    from tests._kit import git_init_and_commit, git_commit_all

    repo = tmp_path / "root"
    base = git_init_and_commit(repo, {"a.py": "x=1\n"})
    (repo / "b.py").write_text("y=1\n")
    git_commit_all(repo, "candidate")
    tree = _git(repo, "rev-parse", "HEAD^{tree}")
    (repo / "live.py").write_text("z=1\n")
    lease = tmp_path / "job.toml"
    lease.write_text(f'schema=1\nbase="{base}"\nallow_globs=["b.py"]\n')
    lease.chmod(0o600)
    out = tmp_path / "facts"
    assert run_facts_cli(["--root", str(repo), "--tree", tree, "--lease", str(lease), "--output", str(out)]) == 0
    header, files = _parse_jsonl(out.read_text())
    assert header["touched_set"] == ["b.py"] and header["exit_code"] == 0
    assert set(files) == {"a.py", "b.py"}


@pytest.fixture(scope="module")
def native_cli(shared_native_cli):
    return shared_native_cli


def test_n1_corpus(native_cli, tmp_path):
    from tests._kit import git_init_and_commit
    from tests.ng.S.test_script_parity import assert_script_parity

    corpus = runner.build_synthetic_corpus(tmp_path / "corpus")
    git_init_and_commit(corpus, {})
    assert len(runner.assert_parity(native_cli, corpus)) >= 35
    assert_script_parity(runner.assert_parity, native_cli, tmp_path / "scripts")


@pytest.mark.parametrize("case", runner.SCOPES)
def test_n1_import_scopes(native_cli, tmp_path, case):
    runner.assert_scopes(native_cli, tmp_path / "repo", case)


def test_n1_rust_ownership(native_cli, tmp_path):
    root = tmp_path / "repo"
    runner.rust_layout(root)
    rows = runner.assert_parity(native_cli, root, check=True)
    assert {e["target"] for e in rows["src/user.rs"]["edges"]} == {"src/a.rs", "src/b.rs"}
    assert [e["kind"] for e in rows["src/included.rs"]["edges"]] == ["unresolved"]
    assert [e["kind"] for e in rows["src/dual.rs"]["edges"]] == ["unresolved"]
    assert not rows["tests/run.rs"]["edges"]
    assert any(e["target"] == "src/included.rs" for e in rows["src/lib.rs"]["edges"])
    assert any(e["kind"] == "unresolved" for e in rows["src/lib.rs"]["edges"])


@pytest.mark.parametrize("case,source,files,layer,cycle", [pytest.param(*c, id=c[0]) for c in runner.r2_cases()])
def test_n1_r2(native_cli, tmp_path, case, source, files, layer, cycle):
    runner.assert_r2(native_cli, tmp_path / "repo", case, source, files, layer, cycle)
    if case.startswith("glob_reach_"):
        # The type of `X` is `b::inner::X` for rustc. `src/lib.rs` uses no name of `b`, it only passes them on.
        rows = _parse_jsonl(runner.native_stream(native_cli, tmp_path / "repo", "--no-cache"))[1]
        edges = {path: [tuple(row[2:4]) for row in rows[path]["imports"]] for path in ("src/a.rs", "src/lib.rs")}
        assert edges == {"src/a.rs": [("a", "b"), ("a", "crate")], "src/lib.rs": []}
