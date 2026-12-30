"""CLI and repository integration across the S0–S8 producer interfaces."""

from dataclasses import replace
import json
import os
from pathlib import Path
import subprocess
import sys
import tomllib

import pytest

from goodfence import cli, cli_full, compression, config, policy_diff, policy_pins
from goodfence.agent import safeio
from goodfence.cache_store import BlobCacheStore
from tests._kit import git_commit_all, git_init_and_commit, git_run

CFG = config.CONFIG_REL
CPP = """# keep this comment
languages = ["cpp"]
[layers.cpp]
include_roots = []
[[layers.forbid]]
id = "private"
langs = ["cpp"]
from = ["src/**"]
to = ["inc/**"]
reason = "Private implementation"
"""
WARN = "goodfence-file-compression"
UNAVAILABLE = "goodfence-compression-unavailable"
CHECK = ("check", "--target", "main")
CI = CHECK + ("--ci",)


def invoke(capsys, repo, *args, expect=0):
    capsys.readouterr()
    code = cli.main([*map(str, args), "--root", str(repo)])
    out, err = capsys.readouterr()
    assert code == expect, (out, err)
    return out, err


def database(path, *files, args=("-Iinc",), directory="/builder/tree"):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps([dict(file=p, directory=directory, arguments=["clang++", *args, p])
                                for p in files]))
    return path


@pytest.fixture
def project(tmp_path):
    root = tmp_path / "repo"
    git_init_and_commit(root, {CFG: CPP, "src/a.cpp": "", "inc/secret.h": "", "other/a.h": ""})
    db = database(tmp_path / "pkg/compile_commands.json", "src/a.cpp")
    return root, db


@pytest.fixture
def tty(monkeypatch):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)


def command(db):
    return ("cpp-import", "--db", db, "--map-prefix", "/builder/tree=.")


def test_verify_has_no_writes_and_import_never_executes(project, capsys, monkeypatch):
    root, db = project
    secret = "/opt/DO_NOT_PRINT"
    database(db, "src/a.cpp", args=("-Iinc", "-DKEY=DO_NOT_PRINT", "-isystem" + secret))
    args = command(db)
    fragment, err = invoke(capsys, root, *args)
    assert "DO_NOT_PRINT" not in err + fragment and "host-system sha256=" in err
    assert fragment.endswith("\n") and "db-" in fragment
    invoke(capsys, root, *args, "--verify", expect=1)
    (root / CFG).write_text(CPP + fragment)
    invoke(capsys, root, *args, "--verify", expect=1)
    git_commit_all(root, "managed policy")
    monkeypatch.delenv("GOODFENCE_NO_CACHE")
    monkeypatch.setattr(cli_full, "cache_state_base", lambda: pytest.fail("cache access"))
    real_open, real_spawn = os.open, subprocess.Popen

    def readonly(path, flags, *a, **kw):
        assert path == os.devnull or not flags & (os.O_CREAT | os.O_WRONLY | os.O_RDWR | os.O_TRUNC)
        assert "DO_NOT_PRINT" not in str(path)
        return real_open(path, flags, *a, **kw)

    def git_only(argv, *a, **kw):
        assert Path(argv[0]).name == "git"
        return real_spawn(argv, *a, **kw)

    def snapshot():
        return {p: (p.stat().st_mtime_ns, p.stat().st_ino) for p in root.rglob("*")}

    before = snapshot()
    with monkeypatch.context() as guard:
        guard.setattr(os, "open", readonly)
        guard.setattr(subprocess, "Popen", git_only)
        guard.setattr(os, "replace", lambda *a, **kw: pytest.fail("replacement"))
        out, err = invoke(capsys, root, *args, "--verify")
        assert not out and "verified" in err
    assert before == snapshot()
    (root / CFG).write_text(CPP + fragment + "# change bytes only\n")
    assert "worktree-policy" in invoke(capsys, root, *args, "--verify", expect=1)[1]
    git_commit_all(root, "format only")
    invoke(capsys, root, *args, "--verify")
    bad = [{"directory": str(root), "file": "src/a.cpp", "command": "clang++ $(touch DO_NOT_PRINT)"}]
    db.write_text(json.dumps(bad))
    out, err = invoke(capsys, root, *args, expect=1)
    assert out.startswith("# Partial") and "DO_NOT_PRINT" not in err + out
    db.write_text('[{"DO_NOT_PRINT":')
    out, err = invoke(capsys, root, *args, expect=2)
    assert not out and "DO_NOT_PRINT" not in err


def test_colcon_scope_cwd_variants_and_incomplete(project, tmp_path, capsys, monkeypatch):
    repo, db = project
    (repo / "src/b.C").write_text("")
    build = tmp_path / "build"
    database(build / "one/compile_commands.json", "src/a.cpp")
    database(build / "two/compile_commands.json", "src/a.cpp", args=("-Iother",))
    (build / "two/ignored").mkdir()
    (build / "two/ignored/compile_commands.json").write_text("invalid")
    monkeypatch.chdir(tmp_path)
    args = ("cpp-import", "--colcon", "build", "--map-prefix", "/builder/tree=.")
    out, err = invoke(capsys, repo, *args, expect=1)
    assert out.startswith("# Partial") and "uncovered=1" in err
    out, err = invoke(capsys, repo, *args, "--scope", "src/*.cpp", "--db", db)
    profiles = tomllib.loads(out)["layers"]["cpp"]["search"]
    assert sorted(p["include_roots"] for p in profiles) == [["inc"], ["other"]]
    assert all(s["from"] == ["src/a.cpp"] for s in profiles)
    assert "databases=3" in err and "duplicates=1" in err and "variants=2" in err
    assert invoke(capsys, repo, *command(db), "--colcon", "build", "--scope", "src/*.cpp") == (out, err)
    invoke(capsys, repo, *args, "--scope", "**", "--verify", expect=2)
    invoke(capsys, repo, *args, "--scope", "**", "--unreal", expect=2)
    invoke(capsys, repo, "cpp-import", expect=2)
    invoke(capsys, repo, "cpp-import", "--unreal", "--map-prefix", "/foo=.", expect=2)
    invoke(capsys, repo, *command(db), "--db", db, expect=2)


def test_write_tty_idempotence_and_db_deletion(project, capsys, monkeypatch):
    repo, db = project
    initial = CPP.replace("\n", "\r\n").encode()
    path = repo / CFG
    path.write_bytes(initial)
    args = (*command(db), "--write")
    invoke(capsys, repo, *args, expect=2)
    assert path.read_bytes() == initial
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    invoke(capsys, repo, *args)
    data = path.read_bytes()
    assert data.startswith(initial) and b"\n" not in data.replace(b"\r\n", b"")
    st = path.stat()
    invoke(capsys, repo, *args)
    assert path.stat().st_ino == st.st_ino and path.read_bytes() == data
    invoke(capsys, repo, "init")
    git_commit_all(repo, "adopt")
    invoke(capsys, repo, *command(db), "--verify")
    git_run(repo, "switch", "-c", "pr")
    (repo / "src/a.cpp").write_text('#include <secret.h>\n')
    git_commit_all(repo, "violation")
    def outputs():
        return [invoke(capsys, repo, *CI, "--format", fmt, expect=1) for fmt in ("text", "json", "sarif")]
    before = outputs()
    assert all("goodfence-layer-forbidden" in out for out, _ in before)
    db.unlink()
    assert outputs() == before


@pytest.mark.parametrize("what", ["db", "config", "waivers", "interrupt", "local-pin"])
def test_atomic_write_revalidates_under_lock(what, project, capsys, tty, monkeypatch):
    repo, db = project
    path = repo / CFG
    path.write_text('mode = "local"\n' + CPP)
    invoke(capsys, repo, "init")
    pin = policy_pins.pin_file_path(repo)
    original = path.read_bytes()
    real = safeio.safe_rmw_repo_file

    def race(root, rel, transform, **kwargs):
        def under_lock(text):
            if what == "db":
                db.write_bytes(db.read_bytes() + b" ")
            if what == "config":
                path.write_bytes(original + b"# concurrent edit")
            if what == "waivers":
                (repo / ".goodfence/waivers.toml").write_text("# concurrent edit")
            if what == "local-pin":
                pin.unlink()
            return transform(text)
        return real(root, rel, under_lock, **kwargs)

    def interrupt(*a, **kw):
        raise OSError("DO_NOT_PRINT")

    monkeypatch.setattr(safeio, "safe_rmw_repo_file", race)
    if what == "interrupt":
        monkeypatch.setattr(os, "replace", interrupt)
    out, err = invoke(capsys, repo, *command(db), "--write", expect=2)
    assert not out and "DO_NOT_PRINT" not in err
    assert path.read_bytes() == original + (b"# concurrent edit" if what == "config" else b"")


def test_local_review_separate(project, capsys, tty):
    repo, db = project
    (repo / CFG).write_text('mode = "local"\n' + CPP)
    args = (*command(db), "--write")
    invoke(capsys, repo, *args, expect=2)
    invoke(capsys, repo, "init")
    pin = policy_pins.pin_file_path(repo)
    other = [pin, *(p for p in (repo / ".goodfence").iterdir() if p != repo / CFG)]
    before = {p: p.read_bytes() for p in other}
    assert "policy accept" in invoke(capsys, repo, *args)[1]
    assert before == {p: p.read_bytes() for p in other}
    assert policy_pins.verify_local_policy_pin(repo)
    invoke(capsys, repo, *args, expect=2)


@pytest.mark.parametrize("mode", ["stale", "overlap", "order", "extra-rule"])
def test_managed_drift_refuses_write(mode, project, capsys, tty):
    repo, db = project
    database(db, "src/a.cpp", args=("-Iinc", "-Iother"))
    args = command(db)
    out, _ = invoke(capsys, repo, *args)
    if mode == "stale":
        out = out.replace("db-", "db-x")
    if mode == "overlap":
        out += out.replace("db-", "manual-")
    if mode == "order":
        out = out.replace('"inc", "other"', '"other", "inc"')
    if mode == "extra-rule":
        out += CPP[CPP.index("[[layers.forbid]]"):].replace("private", "ue-incorrect")
    (repo / CFG).write_text(CPP + out)
    git_commit_all(repo, "drift")
    invoke(capsys, repo, *args, "--verify", expect=1)
    invoke(capsys, repo, *args, "--write", expect=2)
    assert (repo / CFG).read_text() == CPP + out


@pytest.mark.parametrize("with_db", [False, True])
def test_unreal_inventory_verify_and_append(tmp_path, capsys, tty, with_db):
    repo = tmp_path / "unreal"
    tu = "Source/Game/main.cpp"
    git_init_and_commit(repo, {CFG: 'languages = ["cpp"]\n', tu: "", "Source/Game/Game.Build.cs": "",
                               "Game.uproject": '{"Modules":[{"Name":"Game","Type":"Runtime"}]}'})
    args = ("cpp-import", "--unreal")
    if with_db:
        args += command(database(tmp_path / "db.json", tu, args=()))[1:]
    proposal, err = invoke(capsys, repo, *args)
    assert proposal.startswith("# goodfence-ue-inventory-sha256=") and "repository-wide" in err
    invoke(capsys, repo, *args, "--write")
    path = repo / CFG
    adopted = path.read_text()
    assert adopted.endswith(proposal)
    invoke(capsys, repo, *args, "--write")
    git_commit_all(repo, "inventory")
    invoke(capsys, repo, *args, "--verify")
    path.write_text(adopted + proposal.splitlines()[0] + "\n")
    git_commit_all(repo, "double marker")
    invoke(capsys, repo, *args, "--verify", expect=1)
    invoke(capsys, repo, *args, "--write", expect=2)
    path.write_text(adopted)
    plugin = repo / "Plugins/Content/Content.uplugin"
    plugin.parent.mkdir(parents=True)
    plugin.write_text("{}")
    git_commit_all(repo, "new plugin")
    assert "inventory" in invoke(capsys, repo, *args, "--verify", expect=1)[1]


def size_policy(mode="warn", warn=90, fail=100):
    return f'languages = ["python"]\n[size]\nwarn_lines = {warn}\nfail_lines = {fail}\ncompression = "{mode}"\n'


A = "x = 1\n"
D = "x=1;y=2;z=3\n"


def protected(tmp_path, capsys, mode="warn", waiver=False):
    repo = tmp_path / "project"
    git_init_and_commit(repo, {CFG: size_policy(mode), "app.py": A * 90})
    invoke(capsys, repo, "init")
    if waiver:
        (repo / ".goodfence/waivers.toml").write_text(
            '[[waiver]]\nid="size"\nrule="goodfence-file-size-limit"\nsymbol="*"\n'
            'reason="Size exception"\nexpires="2099-02-28"\n'
        )
    git_commit_all(repo, "protect")
    git_run(repo, "switch", "-c", "pr")
    return repo


def test_config_roundtrip_and_off_no_work(tmp_path, capsys, monkeypatch):
    for mode in ("off", "warn"):
        cfg, error = config.parse_config(config.format_config(compression=mode))
        assert not error and cfg.compression == mode
        assert ("compression" in config.format_config(compression=mode)) == (mode == "warn")
    for value in ('"enforce"', '"WARN"', "true", "[]", "1"):
        assert "compression" in config.parse_config("[size]\ncompression=" + value)[1]
    with pytest.raises(ValueError):
        config.format_config(compression="enforce")
    repo = protected(tmp_path, capsys, "off")
    monkeypatch.setattr(compression, "evaluate_compression", lambda *a, **kw: pytest.fail("off did work"))
    (repo / "app.py").write_text(D * 90)
    git_commit_all(repo, "pack")
    for args in (CHECK, CI):
        out, _ = invoke(capsys, repo, *args, "--json")
        assert not json.loads(out)["findings"]


def test_advisory_formats_waiver_and_ci_cache_veto(tmp_path, capsys, monkeypatch):
    repo = protected(tmp_path, capsys, waiver=True)
    (repo / "app.py").write_text(A * 75 + D * 15)
    (repo / "oversize.py").write_text(D * 101)
    (repo / "broken.py").write_text("x = (\n")
    git_commit_all(repo, "pack and waiver")
    monkeypatch.delenv("GOODFENCE_NO_CACHE")
    monkeypatch.setattr(cli_full, "cache_state_base", lambda: pytest.fail("CI cache lookup"))
    text, _ = invoke(capsys, repo, *CI)
    assert WARN in text and UNAVAILABLE in text and "WARN" in text
    doc = json.loads(invoke(capsys, repo, *CI, "--json")[0])
    assert doc["ok"] and doc["hard_fail"] == 0 and len(doc["waived"]) == 1
    findings = {f["rule"]: f for f in doc["findings"]}
    assert set(findings) == {WARN, UNAVAILABLE, "goodfence-parse-skipped"}
    assert findings[WARN]["file"] == "app.py" and findings[WARN]["line"] == 1
    assert "old L=90" in findings[WARN]["detail"] and "proj" in findings[WARN]["actual"]
    report = json.loads(invoke(capsys, repo, *CI, "--format", "sarif")[0])["runs"][0]
    assert {r["ruleId"] for r in report["results"]} == set(findings)
    for rule in report["tool"]["driver"]["rules"]:
        if rule["id"] == "goodfence-parse-skipped":
            continue
        assert rule["shortDescription"]["text"] and rule["defaultConfiguration"]["level"] == "warning"


def test_projection_refill_and_dual_policy(tmp_path, capsys, monkeypatch):
    repo = protected(tmp_path, capsys)
    (repo / CFG).write_text(size_policy(warn=85, fail=95))
    (repo / "app.py").write_text(A * 75 + D * 15)
    git_commit_all(repo, "tighten and pack")
    seen = []
    real = compression.evaluate_compression
    def observe(*args, **kwargs):
        seen.append((kwargs["warn_lines"], kwargs["fail_lines"]))
        return real(*args, **kwargs)
    monkeypatch.setattr(compression, "evaluate_compression", observe)
    out, _ = invoke(capsys, repo, *CI, "--json")
    assert sorted(seen) == [(85, 95), (90, 100)]
    warning, = [f for f in json.loads(out)["findings"] if f["rule"] == WARN]
    assert warning["expected"] == "fail_lines=95 warn_lines=85"
    assert "refill" in warning["actual"] and "proj" in warning["actual"]


def test_tightening_loosen_and_target_advance(tmp_path, capsys):
    repo = protected(tmp_path, capsys, mode="off")
    (repo / CFG).write_text(size_policy())
    (repo / "app.py").write_text(A * 75 + D * 15)
    git_commit_all(repo, "enable")
    git_run(repo, "switch", "main")
    (repo / "advanced.py").write_text(A * 10)
    git_commit_all(repo, "target moves")
    git_run(repo, "switch", "pr")
    out, _ = invoke(capsys, repo, *CI, "--json")
    doc = json.loads(out)
    assert doc["files_by_lang"]["python"] == 2
    assert WARN in out and "off -> warn" in out
    git_run(repo, "branch", "enabled")
    (repo / CFG).write_text(size_policy("off"))
    git_commit_all(repo, "disable")
    check = ("check", "--ci", "--target", "enabled")
    assert "OWNER REVIEW REQUIRED" in invoke(capsys, repo, *check)[0]
    (repo / "app.py").write_text(D * 90)
    git_commit_all(repo, "mix")
    out, _ = invoke(capsys, repo, *check, expect=1)
    assert "goodfence-policy-mixed" in out and "warn -> off" in out


def test_unique_rename_and_absolute_untracked(tmp_path, capsys, monkeypatch):
    repo = protected(tmp_path, capsys)
    git_run(repo, "mv", "app.py", "new.py")
    seen = []
    real = compression.evaluate_compression
    def observe(*args, **kwargs):
        seen.append(kwargs)
        return real(*args, **kwargs)
    monkeypatch.setattr(compression, "evaluate_compression", observe)
    invoke(capsys, repo, *CHECK)
    assert seen and all(call["rename_pairs"] == {"app.py": "new.py"} for call in seen)
    (repo / "tests").mkdir()
    (repo / "tests/test_new.py").write_text("x=1;" * 400 + "\n")
    out, _ = invoke(capsys, repo, *CHECK)
    assert WARN in out and "tests/test_new.py" in out and "old none" in out


def test_exact_c_dialect_cold_warm_and_ci(tmp_path, capsys, monkeypatch):
    repo = tmp_path / "mixed"
    policy = CPP + '[[layers.cpp.search]]\nid="actual"\nfrom=["src/**"]\ninclude_roots=["inc"]\n'
    policy += '[size]\ncompression="warn"\n'
    git_init_and_commit(repo, {CFG: policy, "inc/secret.h": "", "src/first.cpp": ""})
    assert cli.main(["attach", str(repo), "--target", "main", "--mode", "team"]) == 0
    assert (repo / CFG).read_text() == policy
    old = policy_diff.load_policy_from_worktree(repo).config
    assert not policy_diff.policy_scan_matches(old, replace(old, compression="off"), None)
    git_commit_all(repo, "protected")
    git_run(repo, "switch", "-c", "pr")
    raw = '#define R ""\nR"(x";\n#include "secret.h"\nGTEST_SKIP();\n// )"\n'
    for name in ("x.c", "other.C"):
        (repo / "src" / name).write_text(raw)
    git_commit_all(repo, "physical dialects")
    monkeypatch.delenv("GOODFENCE_NO_CACHE")
    monkeypatch.setenv("GOODFENCE_NO_LOCAL_METRICS", "1")
    hits = []
    real_get = BlobCacheStore.get
    def observe(*args, **kwargs):
        result = real_get(*args, **kwargs)
        hits.append(result is not None)
        return result
    monkeypatch.setattr(BlobCacheStore, "get", observe)
    def check(*args):
        doc = json.loads(invoke(capsys, repo, *args, "--json", expect=1)[0])
        return sorted((f["file"], f["rule"], f["line"]) for f in doc["findings"])
    expected = [("src/x.c", "goodfence-layer-forbidden", 3), ("src/x.c", "goodfence-test-skip-added", 4)]
    assert check(*CHECK) == expected and hits and not any(hits)
    hits.clear()
    assert check(*CHECK) == expected and hits and all(hits)
    hits.clear()
    assert check(*CI) == expected and not hits


def test_all_runtime_ranks_present():
    root = Path(__file__).resolve().parents[1]
    result = subprocess.run([sys.executable, "-B", "scripts/check_architecture.py", "--check"],
                            cwd=root, capture_output=True, text=True, check=True)
    assert "120 modules" in result.stdout and "0 inversions, 0 cycles, 0 LOC violations" in result.stdout


def test_scan_only_observed_generated_miss(project, capsys):
    repo, db = project
    (repo / "src/a.cpp").write_text(
        '#include "build/missing.h"\n#include "generated/present.h"\n#include "ordinary.h"\n'
    )
    (repo / "inc/generated").mkdir()
    (repo / "inc/generated/present.h").write_text("")
    out, err = invoke(capsys, repo, *command(db))
    assert "generated_headers" not in out
    assert err.count("generated-candidate") == 1 and "build/missing.h" in err
    assert "ordinary.h" not in err and "present.h" not in err


def test_invalid_policy_and_non_git_verify(tmp_path, project, capsys, tty):
    repo, db = project
    path = repo / CFG
    path.write_text('unknown = "DO_NOT_PRINT"')
    for flags in ([], ["--write"], ["--verify"]):
        out, err = invoke(capsys, repo, *command(db), *flags, expect=2)
        assert not out and "DO_NOT_PRINT" not in err
    nongit = tmp_path / "non_git"
    nongit.mkdir()
    invoke(capsys, nongit, *command(db), "--verify", expect=2)
    with pytest.raises(SystemExit) as error:
        cli.main(["cpp-import", "--verify", "--write", "--db", "/DO_NOT_PRINT"])
    assert error.value.code == 2 and "DO_NOT_PRINT" not in capsys.readouterr().err


def test_combined_cap_and_incomplete_never_install(project, capsys, tty):
    repo, db = project
    path = repo / CFG
    full = CPP + "".join(
        f'[[layers.cpp.search]]\nid="other-{i}"\nfrom=["other/**"]\ninclude_roots=[]\n' for i in range(256)
    )
    path.write_text(full)
    out, err = invoke(capsys, repo, *command(db), expect=1)
    assert out.startswith("# Partial") and "profiles=257" in err
    invoke(capsys, repo, *command(db), "--write", expect=1)
    assert path.read_text() == full
    path.write_text(CPP)
    (repo / "src/uncovered.c").write_text("")
    invoke(capsys, repo, *command(db), "--write", expect=1)
    assert path.read_text() == CPP


def test_ue_append_missing_and_reject_changed_globals(tmp_path, capsys, tty):
    repo = tmp_path / "project"
    git_init_and_commit(repo, {CFG: 'languages=["cpp"]\n', "Source/Core/x.cpp": "",
                               "Source/Core/Core.Build.cs": "",
                               "Core.uproject": '{"Modules":[{"Name":"Core","Type":"Runtime"}]}'})
    args = ("cpp-import", "--unreal")
    fragment, _ = invoke(capsys, repo, *args)
    path = repo / CFG
    path.write_text('# keep\n' + fragment.splitlines()[0] + '\n')
    invoke(capsys, repo, *args, "--write")
    assert path.read_text().count("goodfence-ue-inventory") == 1
    text = path.read_text()
    start, end = text.index("[[layers.cpp.search]]"), text.index("[[layers.forbid]]")
    path.write_text(text[:start] + text[end:])
    invoke(capsys, repo, *args, "--write")
    assert config.load_config(repo)[0] == config.parse_config(text)[0]
    changed = text.replace("uht_generated_headers = true", "uht_generated_headers = false")
    path.write_text(changed)
    invoke(capsys, repo, *args, "--write", expect=2)
    assert path.read_text() == changed


def test_early_warning_baseline_minimum_and_preview(tmp_path, capsys):
    repo = protected(tmp_path, capsys)
    (repo / "app.py").write_text(A * 75 + D * 15)
    # A larger config cannot lift the local baseline limits.
    (repo / CFG).write_text(size_policy(warn=950, fail=1000).replace('languages', 'mode="local"\nlanguages'))
    (repo / ".git").rename(tmp_path / "detached_git")
    (repo / "preview.py").write_text("x = [" + "1," * 550 + "]\n")
    doc = json.loads(invoke(capsys, repo, "check", "--json")[0])
    warning, = [f for f in doc["findings"] if f["file"] == "preview.py"]
    assert warning["rule"] == WARN and "absolute-only" in warning["detail"]
    assert "warn_lines reasons=abs" in warning["actual"]
    assert warning["expected"] == "fail_lines=100 warn_lines=90"


def test_verified_policy_pins_cover_all_four_files(project, capsys, tty):
    repo, db = project
    invoke(capsys, repo, *command(db), "--write")
    invoke(capsys, repo, "init")
    git_commit_all(repo, "managed")
    args = (*command(db), "--verify")
    invoke(capsys, repo, *args)
    for rel in policy_diff.POLICY_FILES:
        path = repo / rel
        raw = path.read_bytes()
        path.write_bytes(raw + b"\n")
        assert "worktree-policy" in invoke(capsys, repo, *args, expect=1)[1]
        path.write_bytes(raw)
    invoke(capsys, repo, *args)
