"""S0 handoff contracts, independent import graph and release policy controls."""

from dataclasses import FrozenInstanceError, replace
import inspect
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

from goodfence import bootstrap, cli, config, config_values, source_io, terminal
from goodfence.agent import safeio
from goodfence.config import GoodfenceConfig, format_config, parse_config
from goodfence.config_values import CppLayerConfig, CppSearch
from goodfence.langs import _cpp_scan, _rust_layers, _rust_syntax, cpp, rust
from goodfence.langs.registry import scan_files
from goodfence.layer_config import format_layer_rules
from goodfence.layers import LayerSnapshot
from goodfence.model import LayerRef, LayerRule, LayerSite
from scripts import check_architecture as gate
from tests._kit import git_init_and_commit, git_run

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / gate.SRC
SCRIPT = ROOT / "scripts/check_architecture.py"


def test_legacy_positional_and_ordered_roundtrip():
    roots = ("z", "a", ".")
    old = CppLayerConfig(roots, ("internal/**",), ("external/**",))
    assert (old.generated_headers, old.uht_generated_headers, old.search) == ((), False, ())
    rule = LayerRule("core", ("cpp",), ("core/**",), ("ui/**",), (), (), True, "Keep UI separate.")
    text = format_config(languages=("cpp",), layer_rules=(rule,), cpp=old)
    parsed, error = parse_config(text)
    assert error is None and parsed.cpp == old
    assert format_config(languages=parsed.languages, layer_rules=parsed.layer_rules, cpp=parsed.cpp) == text
    assert GoodfenceConfig(compression="off") == GoodfenceConfig()
    assert parsed.compression == "off"
    assert inspect.signature(GoodfenceConfig).parameters["compression"].kind is inspect.Parameter.KEYWORD_ONLY

    profile = CppSearch("desktop", ("core/**",), roots, ("quote",), ("sdk",), "a")
    default = CppSearch("other", ("ui/**",), ())
    assert (default.quote_roots, default.system_roots, default.entry_root) == ((), (), None)
    new = replace(old, generated_headers=("gen.h",), uht_generated_headers=True, search=(profile, default))
    assert new.search[0].include_roots == roots
    assert new != replace(new, search=(replace(profile, include_roots=roots[::-1]), default))
    assert new.generated_headers == ("gen.h",) and new.uht_generated_headers
    for obj in (profile, new):
        assert not hasattr(obj, "__dict__")
        with pytest.raises(FrozenInstanceError):
            obj.include_roots = ()
    with pytest.raises(TypeError):
        CppLayerConfig((), (), (), ())
    for key in ("generated_headers", "uht_generated_headers", "search"):
        assert inspect.signature(CppLayerConfig).parameters[key].kind is inspect.Parameter.KEYWORD_ONLY


def test_ignored_disk_dir_is_not_a_root(tmp_path):
    rev = git_init_and_commit(tmp_path, {
        ".gitignore": "build/\n", "src/main.cpp": "int main() {}\n", "vendor/inc/one.h": "",
    })
    (tmp_path / "build").mkdir()
    (tmp_path / "build/generated.h").write_text("")
    (tmp_path / "link").symlink_to("vendor", target_is_directory=True)
    cfg = GoodfenceConfig()
    for tree in (None, rev):
        snap = LayerSnapshot(tmp_path, cfg, tree_oid=tree)
        assert snap.dirs == frozenset({"", "src", "vendor", "vendor/inc"})
        assert isinstance(snap.dirs, frozenset)
        assert snap.dirs == source_io.snapshot_dirs(snap.all_repo_paths)
        assert "vendor/inc/one.h" not in snap.eligible_paths
        if tree is None:
            assert "link" in snap.blocked
        assert snap.read_bytes("src/main.cpp") == b"int main() {}\n"
        snap.verify()
    charges = []
    dirs = source_io.snapshot_dirs(["a/b/x", "a/b/y", "a/c/z", "top"], charges.append)
    assert dirs == frozenset({"", "a", "a/b", "a/c"})
    assert charges == ["a/b/x", "a/b/x", "a/c/z"]


def test_cpp_context_is_outside_physical_identity():
    site = LayerSite("main.c", 1, 0, "cpp-include", "")
    ref = LayerRef("cpp", "main.c", site, '"hdr.h"', ())
    assert ref.cpp_context is None
    other = replace(ref, cpp_context=("desktop", 2))
    assert other.cpp_context == ("desktop", 2)
    assert len({ref, other, replace(ref, cpp_context=("server", None))}) == 1
    assert inspect.signature(LayerRef).parameters["cpp_context"].kind is inspect.Parameter.KEYWORD_ONLY


@pytest.mark.parametrize("scan", [_cpp_scan.scan_cpp_ops, cpp.scan_cpp_ops, cpp.cpp_facts])
def test_dialect_contract(scan):
    facts = scan is cpp.cpp_facts
    parameter = inspect.signature(scan).parameters["dialect"]
    assert parameter.kind is inspect.Parameter.KEYWORD_ONLY
    assert parameter.default == (None if facts else "cpp")
    source = '#include "a.h"\n'
    args = ("main.c", source, None) if facts else (source,)
    assert scan(*args) == scan(*args, dialect="cpp") == scan(*args, dialect="c")
    with pytest.raises(ValueError):
        scan(*args, dialect="c++")


@pytest.mark.parametrize("old,new,names", [
    (config, config_values, "CONFIG_REL CPP_LAYER_ONLY CppLayerConfig CppSearch toml_str _TOML_ESCAPES "
                            "_strip_leading_dot_slash _compile_globs _match_glob_pattern matches_any_glob"),
    (safeio, source_io, "UnsafePathError LayerInputReadError _DIR_FLAGS _READ_FLAGS _FileId _ReadMap "
                        "_split_safe_rel _identity _trusted _child_dir _path_handle open_dir_nofollow "
                        "_source_identity _record_worktree_path _record_worktree_identity _verify_sources "
                        "_worktree_reads _worktree_checks verify_worktree_reads track_worktree_reads "
                        "track_layer_listing layer_worktree_stat _legacy_stat _check_listing_dir _layer_listing "
                        "_worktree_walk list_nongit_layer_paths read_layer_worktree_bytes read_worktree_source_bytes "
                        "safe_read_repo_file _read_at private_leaf"),
    (cli, bootstrap, "cmd_init _prepare_baseline_cmd _resolve_active_langs _check_local_pin_before_single_file_edit "
                     "_scan_worktree _scan_and_analyze _layer_edges _validate_layer_policy _policy_snapshot "
                     "_verify_policy_snapshot _require_complete_layers _keep_newlines"),
    (cli, terminal, "_require_interactive_tty"),
    (bootstrap, terminal, "_require_interactive_tty"),
    (rust, _rust_syntax, "_ident _expand_use _rust_string"),
    (_rust_layers, _rust_syntax, "_ident _expand_use _rust_string"),
])
def test_reexports(old, new, names):
    for name in names.split():
        assert getattr(old, name) is getattr(new, name)


def test_frontend_does_not_load_registry():
    assert (SRC / "langs/__init__.py").read_bytes() == b""
    code = "import sys, goodfence.langs.cpp; assert 'goodfence.langs.registry' not in sys.modules"
    subprocess.run([sys.executable, "-B", "-P", "-c", code], check=True,
                   env={**os.environ, "PYTHONPATH": str(ROOT / "src")})


def run_gate(*args, script=SCRIPT):
    return subprocess.run([sys.executable, "-I", "-S", "-B", str(script), *args],
                          text=True, capture_output=True)


def test_architecture_and_loc():
    result = run_gate("--check")
    assert result.returncode == 0, result.stderr
    assert "0 inversions, 0 cycles, 0 LOC violations" in result.stdout
    result = run_gate("--graph")
    assert result.returncode == 0, result.stderr
    graph = json.loads(result.stdout)
    assert ["agent/attach.py", "bootstrap.py"] in graph["explicit"]
    assert ["langs/cpp.py", "langs/__init__.py"] in graph["implicit"]
    assert ["langs/__init__.py", "__init__.py"] in graph["implicit"]
    assert ["bootstrap.py", "langs/__init__.py"] in graph["implicit"]


@pytest.fixture(scope="module")
def inventory():
    ranks, defense, pending, limits = gate.manifest(ROOT)
    retired = limits["retired"]
    assert set(ranks.values()) == set(range(16))
    assert (set(ranks) | set(retired)) == set(limits["runtime"])
    assert len(ranks) + len(retired) == len(limits["runtime"]) == 126
    assert len(defense) == 5
    files, _, _ = gate.sources(ROOT, ranks, pending, limits)
    return ranks, defense, files, retired


def test_generated_rules_match_layer_engine(inventory):
    ranks, defense, files, retired = inventory
    section = gate.generate(ranks, defense)
    assert run_gate("--generate").stdout == section
    cfg, err = parse_config('languages = ["python"]\n' + section)
    assert not err and len(cfg.layer_rules) == 21
    assert format_layer_rules(cfg.layer_rules) == section
    for i, rule in enumerate(cfg.layer_rules[:16]):
        assert rule.id == f"gf-rank-{i:02}"
        assert set(rule.from_globs) == {gate.SRC + p for p, r in ranks.items() if r == i}
        assert set(rule.to_globs) == {gate.SRC + p for p, r in ranks.items() if r >= i}
        assert not rule.waivable and rule.langs == ("python",)

    def measure(sources):
        layer = scan_files({gate.SRC + p: data.decode() for p, data in sources.items()}, config=cfg).layers
        assert layer.status == "complete" and not layer.input_errors and not layer.omitted_rules
        return layer.edges

    assert not measure(files)
    for statement, target in [(b"from goodfence import cli as c", "cli.py"),
                              (b"from .model import LayerRef", "model.py")]:
        src = "terminal.py"
        mutant = {**files, src: files[src] + b"\n" + statement + b"\n"}
        with pytest.raises(ValueError, match=f"rank inversion {src} -> {target}"):
            gate.graph(mutant, ranks, defense, retired)
        assert any(e.source == gate.SRC + src and e.target == gate.SRC + target and e.rule == "gf-rank-00"
                   for e in measure(mutant))


@pytest.mark.parametrize("statement,diagnostic", [
    ("if False:\n    from .. import cli as hidden", "rank inversion"),
    ("from goodfence import *", "star"),
    ("__import__('goodfence.cli')", "dynamic"),
    ("from importlib import import_module as f\nf('goodfence.cli')", "dynamic"),
    ("import goodfence.agent.launch", "cycle"),
    ("from goodfence import missing", "unresolved"),
])
def test_ast_controls(inventory, statement, diagnostic):
    ranks, defense, files, retired = inventory
    path = "agent/launch.py"
    with pytest.raises(ValueError, match=diagnostic):
        gate.graph({**files, path: files[path] + statement.encode() + b"\n"}, ranks, defense, retired)


def test_implicit_initializer_violation(inventory):
    ranks, defense, files, retired = inventory
    with pytest.raises(ValueError, match="implicit initializer rank langs/cpp.py -> langs/__init__.py"):
        gate.graph(files, {**ranks, "langs/__init__.py": 1}, defense, retired)
    with pytest.raises(ValueError, match="cycle"):
        gate.graph({**files, "agent/__init__.py": b"from . import launch\n"}, ranks, defense, retired)


@pytest.mark.parametrize("statement", [
    "def hidden():\n    import os as env",
    "from . import cli as c",
    "from sys import stdout as out",
    "import sys as s\nstream = s.stderr",
    "import json as j\nread = j.load",
    "opener = open\nopener('file')",
    "getattr(sys, 'modules')",
])
@pytest.mark.parametrize("path", ["cache_ir.py", "cache_fields.py"])
def test_cache_purity(inventory, statement, path):
    ranks, defense, files, retired = inventory
    bad = files[path] + statement.encode() + b"\n"
    with pytest.raises(ValueError, match=f"{path} forbidden"):
        gate.graph({**files, path: bad}, ranks, defense, retired)


@pytest.fixture
def copy_tree(tmp_path):
    for p in (SCRIPT, ROOT / "scripts/architecture.toml", ROOT / "scripts/loc_limits.toml"):
        (tmp_path / "scripts").mkdir(exist_ok=True)
        shutil.copy(p, tmp_path / "scripts")
    shutil.copytree(SRC, tmp_path / gate.SRC, ignore=shutil.ignore_patterns("__pycache__"))
    return tmp_path


@pytest.mark.parametrize("mutation,diagnostic", [
    ("excess", "LOC"), ("unlisted", "unlisted runtime"), ("moved", "missing runtime"),
    ("initializer", "LOC"), ("stale", "stale LOC ceiling"), ("rank", "stale rank"),
    ("pending", "rank inversion"), ("staged", "LOC"), ("repo", "LOC"),
])
def test_gate_negative_controls(copy_tree, mutation, diagnostic):
    base = copy_tree / gate.SRC
    scripts = copy_tree / "scripts"
    if mutation == "excess":
        (base / "terminal.py").write_bytes(b"\n" * 55 + b"#")
    elif mutation == "unlisted":
        (base / "stray.py").touch()
    elif mutation == "moved":
        (base / "model.py").rename(base / "new.py")
    elif mutation == "initializer":
        (base / "langs/__init__.py").write_bytes(b"\n")
    elif mutation == "stale":
        p = scripts / "loc_limits.toml"
        p.write_text(p.read_text().replace('"terminal.py" = 55', '"terminal.py" = 56'))
    elif mutation == "rank":
        p = scripts / "architecture.toml"
        p.write_text(p.read_text().replace('    "langs/__init__.py",\n', '').replace(
            '01 = [', '01 = [\n    "langs/__init__.py",'))
    elif mutation == "pending":
        (base / "compdb.py").write_text("import goodfence.cli\n")
    elif mutation == "staged":
        git_run(copy_tree, "init")
        (copy_tree / "tests").mkdir()
        (copy_tree / "tests/new.py").write_bytes(b"\n" * 851)
        git_run(copy_tree, "add", "tests/new.py")
    elif mutation == "repo":
        (scripts / "extra.py").write_bytes(b"\n" * 1000)
    result = run_gate("--check", script=scripts / SCRIPT.name)
    assert result.returncode == 1 and diagnostic in result.stderr, result
    assert "Traceback" not in result.stderr


def test_retired_table_accepts_disk_presence_and_skips_rule_emission(copy_tree):
    import hashlib
    import re
    import tomllib

    scripts = copy_tree / "scripts"
    arch_path = scripts / "architecture.toml"
    gate_path = scripts / SCRIPT.name
    gf_dir = copy_tree / ".goodfence"
    gf_dir.mkdir()
    retired_by_rank = {
        "00": ["review/http_child.py"],
        "01": ["review/arbitration_contract.py", "review/egress_policy.py"],
        "09": ["review/providers.py"],
        "10": ["review/runner.py"],
        "11": ["review/arbitrate.py"],
    }
    retired_all = {p for ps in retired_by_rank.values() for p in ps}
    base_text = re.sub(r"(?ms)\n?^\[retired\]\n.*?(?=^\[|\Z)", "", arch_path.read_text("utf-8"))
    for mod in sorted(retired_all):
        base_text = base_text.replace(f'    "{mod}",\n', "")
    retired_lines = ["\n[retired]"]
    for rank, mods in retired_by_rank.items():
        retired_lines.append(f"{rank} = {json.dumps(mods)}")
    text = base_text.rstrip() + "\n" + "\n".join(retired_lines) + "\n"

    # Changing [retired] without updating RANK_HASH must fail closed (even if base already has [retired]).
    stale_text = text.replace('10 = ["review/runner.py"]', '12 = ["review/runner.py"]')
    arch_path.write_text(stale_text, encoding="utf-8")
    stale = run_gate("--check", script=gate_path)
    assert stale.returncode == 1 and "stale rank" in stale.stderr

    # Update RANK_HASH in the temp checker and regenerate policy.
    arch_path.write_text(text, encoding="utf-8")
    cur_hash = gate.RANK_HASH

    def _pin_and_check(toml_text: str):
        nonlocal cur_hash
        arch_path.write_text(toml_text, encoding="utf-8")
        nxt_hash = hashlib.sha256(json.dumps(tomllib.loads(toml_text), sort_keys=True).encode()).hexdigest()
        gate_path.write_text(gate_path.read_text("utf-8").replace(cur_hash, nxt_hash), encoding="utf-8")
        cur_hash = nxt_hash
        return run_gate("--check", script=gate_path)

    new_hash = hashlib.sha256(json.dumps(tomllib.loads(text), sort_keys=True).encode()).hexdigest()
    gate_path.write_text(gate_path.read_text("utf-8").replace(cur_hash, new_hash), encoding="utf-8")
    cur_hash = new_hash
    gen = run_gate("--generate", script=gate_path)
    assert gen.returncode == 0, gen.stderr
    for mod in retired_all:
        assert f"src/goodfence/{mod}" not in gen.stdout
    (gf_dir / "config.toml").write_text('languages = "auto"\n\n' + gen.stdout, encoding="utf-8")

    # With all six retired files still on disk, --check passes cleanly.
    ok = run_gate("--check", script=gate_path)
    assert ok.returncode == 0, ok.stderr
    assert "0 inversions, 0 cycles, 0 LOC violations" in ok.stdout

    # Rank inversion inside a retired module is still caught while on disk.
    runner_file = copy_tree / gate.SRC / "review/runner.py"
    orig_runner = runner_file.read_bytes()
    runner_file.write_bytes(orig_runner + b"\nimport goodfence.cli\n")
    inv = run_gate("--check", script=gate_path)
    assert inv.returncode == 1 and "rank inversion review/runner.py -> cli.py" in inv.stderr
    runner_file.write_bytes(orig_runner)

    # Deleting a file still listed in [retired] fails with missing runtime.
    runner_file.unlink()
    missing = run_gate("--check", script=gate_path)
    assert missing.returncode == 1 and "missing runtime ['review/runner.py']" in missing.stderr
    runner_file.write_bytes(orig_runner)

    # Listing a module in both [ranks] and [retired] is rejected.
    overlap = _pin_and_check(text.replace('00 = [\n', '00 = [\n    "review/http_child.py",\n', 1))
    assert overlap.returncode == 1 and "retired modules still in [ranks]" in overlap.stderr

    # Non-canonical rank keys, non-list groups, and intra-table duplicates fail closed cleanly.
    for mutated, expected in (
        (text.replace('10 = ["review/runner.py"]', '1_0 = ["review/runner.py"]'), "invalid rank '1_0' in [retired]"),
        (text.replace('00 = ["review/http_child.py"]', '00 = "review/http_child.py"'), "[retired].00 must be a list"),
        (text.replace('00 = ["review/http_child.py"]', '00 = 5'), "[retired].00 must be a list"),
        (text + '12 = ["review/arbitrate.py"]\n', "duplicate module 'review/arbitrate.py' in [retired]"),
        (text.replace('01 = [\n', '01 = [\n    "terminal.py",\n', 1), "duplicate module 'terminal.py' in [ranks]"),
    ):
        bad = _pin_and_check(mutated)
        assert bad.returncode == 1 and expected in bad.stderr and "Traceback" not in bad.stderr, bad
