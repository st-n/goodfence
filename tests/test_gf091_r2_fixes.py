"""RC2 and RC3 controls for policy integrity, C++ evidence, Unreal layout and lexical recovery."""

from dataclasses import replace

import pytest

from goodfence import compression, layer_config, ue
from goodfence.config_values import CppLayerConfig, CppSearch
from goodfence.langs import _cpp_resolve as resolver
from goodfence.langs._cpp_scan import scan_cpp_ops
from goodfence.model import ErrorFact, LayerRule
from goodfence.source_io import LayerInputReadError
from tests._kit import git_commit_all, git_init_and_commit, git_run
from tests.test_gf091_s00_architecture_and_contracts import SCRIPT, copy_tree, run_gate
from tests.test_gf091_s06_compdb import row, run
from tests.test_gf091_s07_evaluation import evaluate, snapshot as metric_snapshot
from tests.test_gf091_s08_unreal import policy, project, snapshot, write
from tests.test_gf091_s09_integration import CFG, CI, invoke


@pytest.mark.parametrize("pending", ["", '"compdb.py" = "S6"'])
def test_gate_rejects_edited_rank_with_or_without_pending(copy_tree, pending):
    script = copy_tree / "scripts" / SCRIPT.name
    section = run_gate("--generate", script=script).stdout
    assert 'id = "gf-rank-00"' in section
    config = write(copy_tree, ".goodfence/config.toml", section)
    with (script.parent / "architecture.toml").open("a") as f:
        f.write(f"\n[pending]\n{pending}\n")
    clean = run_gate("--check", script=script)
    assert clean.returncode == int(bool(pending)), clean
    if pending:
        assert "[pending]" in clean.stderr
    config.write_text(section.replace("gf-rank-00", "gf-rank-99", 1))
    edited = run_gate("--check", script=script)
    assert edited.returncode == 1
    assert ("[pending]" if pending else "generated architecture policy differs") in edited.stderr


def test_gate_checks_bytes_and_semantics_independently(copy_tree):
    script = copy_tree / "scripts" / SCRIPT.name
    section = run_gate("--generate", script=script).stdout
    extra = '\n[[layers.forbid]]\nid = "gf-rank-00"\n'
    for changed in (section.replace('id = "gf-rank-00"', 'id  = "gf-rank-00"'), section + extra):
        write(copy_tree, ".goodfence/config.toml", changed)
        result = run_gate("--check", script=script)
        assert result.returncode == 1 and "generated architecture policy differs" in result.stderr


def test_standard_headers_shared_with_schema():
    assert resolver.STANDARD_HEADERS is layer_config.STANDARD_HEADERS
    assert len(resolver.STANDARD_HEADERS) == 195


@pytest.mark.parametrize("data,cause", [
    (b"\xff", "invalid-utf8"), (b"\x00", "nul-byte"), (None, "missing-input"),
    (b"/*", "cpp-unterminated-comment"),
])
@pytest.mark.parametrize("rules", [
    (), (LayerRule("other", ("cpp",), ("other/**",), ("lib/**",), (), (), True, "Other files."),),
])
def test_profile_seed_errors_even_outside_rules(data, cause, rules):
    path = "src/a.cpp"
    paths = frozenset({path})
    cfg = CppLayerConfig((), search=(CppSearch("app", (path,), ()),))
    with pytest.raises(LayerInputReadError) as exc:
        resolver.cpp_profile_closure(cfg, rules, paths=paths, eligible=paths, blocked={},
                                     read=lambda batch: ((p, data) for p in batch))
    assert exc.value.fatal and (exc.value.path, exc.value.cause) == (path, cause)


def test_system_root_ancestors_of_repository_and_mappings(tmp_path):
    repo = tmp_path / "X/r"
    write(repo, "a.cpp", "#include <r/srv/k.h>\n")
    write(repo, "srv/k.h")
    snap = snapshot(repo)

    def propose(root):
        command = row("a.cpp", "-isystem" + str(root), directory=repo)
        return run(snap, [command], mappings=["/build/tree=."])

    for root in (repo.parent, repo.parent / "tmp/..", "/", "/build"):
        result = propose(root)
        assert result.status_code == 1 and dict(result.manual)["external-root"] == 1
        assert not result.tu_chains
    for root in (tmp_path / "Y", "/buil"):
        result = propose(root)
        assert result.status_code == 0 and dict(result.audits)["host-system"] == 1


@pytest.mark.parametrize("tail", [".sub;", ":part;", "[[attr]];", "<:<:attr:>:>;"])
def test_optional_terminator_cannot_truncate_module(tail):
    for trivia in ("", " /* gap */\n// more\n"):
        source = f"import M\n#if A\n;\n#endif\n{trivia}{tail}"
        assert scan_cpp_ops(source) == ((), (ErrorFact("cpp-incomplete-declaration", 1),))


def test_optional_terminator_keeps_independent_directives():
    source = 'import M\n#if A\n;\n#include "first"\n#endif\n#include "second"\n.sub;'
    ops, errors = scan_cpp_ops(source)
    assert errors == (ErrorFact("cpp-incomplete-declaration", 1),)
    assert [op.literal_or_none for op in ops] == ["first", "second"]


@pytest.mark.parametrize("source", [
    "import M;\n", "#if A\nimport M;\n#endif\nint x;",
    "import M\n#if A\n;\n#endif\nint x;\n", "import M\n#if A\n;\n#endif\n;\n",
])
def test_complete_module_stays_clean(source):
    ops, errors = scan_cpp_ops(source)
    assert not errors and [(op.form, op.operand) for op in ops] == [("cpp-module-import", "M")]


@pytest.mark.parametrize("operand,review", [
    ('"BuildVersion.h"', {"generated_headers": ("BuildVersion.h",)}),
    ('"ExtLib/Core.h"', {"external_headers": ("ExtLib/**",)}),
    ("MACRO", {"external_headers": ("ACR",)}),
])
def test_owner_reviewed_quoted_miss_and_computed_operand(tmp_path, operand, review):
    root = project(tmp_path)
    write(root, "Source/Game/file.cpp", f"#include {operand}\n")
    snap = snapshot(root)
    proposal = ue.propose_unreal(snap)
    assert dict(proposal.audits)["unresolved"] == 1
    reviewed = replace(proposal, cpp=replace(proposal.cpp, **review))
    assert ue.verify_unreal(proposal, policy(root, reviewed), snap) == ()


@pytest.mark.parametrize("operand,witness", [
    ('"ExtLib/Core.h"', "misc/ExtLib/Core.h"),
    ("<ExtLib/Core.h>", "misc/ExtLib/Core.h"),
    ('"Game/Missing.h"', None),
    ('"Actor.generated.h"', "vendor/Actor.generated.h"),
    ('"Wrong.generated.h"', None),
    ('"Private.h"', "Source/Tools/Public/Private.h"),
])
def test_required_unknown_still_blocks_review(tmp_path, operand, witness):
    root = project(tmp_path, {"Game": "Runtime", "Tools": "Editor"})
    write(root, "Source/Game/Actor.h", f"#include {operand}\n")
    if witness:
        write(root, witness)
    snap = snapshot(root)
    proposal = ue.propose_unreal(snap)
    config = policy(root, proposal)
    reviewed = replace(config.cpp, generated_headers=(operand[1:-1],))
    assert "reclassified-unknown" in ue.verify_unreal(proposal, replace(config, cpp=reviewed), snap)


@pytest.mark.parametrize("bad", [
    "Plugins/Orphan/Source/Ghost.Target.cs", "Source/Game/Nested.Target.cs",
    "Plugins/Good/Source/Extra/Deep.Target.cs", "Other.Target.cs",
])
def test_target_markers_belong_directly_under_known_owner_source(tmp_path, bad):
    root = project(tmp_path)
    project(root, {"Tools": "Editor"}, plugin="Plugins/Good")
    write(root, "Source/Play.Target.cs")
    write(root, "Plugins/Good/Source/Tools.Target.cs")
    assert ue.propose_unreal(snapshot(root)).status_code == 0
    write(root, bad)
    partial = ue.propose_unreal(snapshot(root))
    assert partial.status_code == 1 and dict(partial.manual)["invalid-marker"] == 1


@pytest.mark.parametrize("lang,path,source", [
    ("cpp", "broken.cpp", 'R"tag(unclosed'),
    ("cpp", "broken.C", 'u8R"(unclosed'),
    ("cpp", "broken.cpp", 'LR"tag(body)other"'),
    ("cpp", "broken.cpp", '"abc\\"'),
    ("cpp", "broken.c", '"abc\\"'),
    ("rust", "broken.rs", '"abc\\"'),
    ("rust", "broken.rs", 'b"abc\\"'),
    ("jsts", "broken.ts", '"abc\\"'),
    ("jsts", "broken.js", "`abc\\`"),
])
def test_truncated_literals_are_unavailable(tmp_path, lang, path, source):
    with pytest.raises(ValueError, match="unterminated"):
        compression.measure(lang, path, source)
    snap = metric_snapshot({path: source}, lang)
    finding, = evaluate(tmp_path, snap, "target", [("A", path, path)])
    assert finding.rule == "goodfence-compression-unavailable" and finding.file == path


@pytest.mark.parametrize("lang,path", [("cpp", "a.cpp"), ("cpp", "a.c"), ("rust", "a.rs"), ("jsts", "a.ts")])
def test_even_backslashes_allow_closure(lang, path):
    assert compression.measure(lang, path, '"abc\\\\"').T == 1


@pytest.mark.parametrize("prefix", ["R", "u8R", "uR", "UR", "LR"])
def test_cpp_raw_splice_is_literal_text(prefix):
    src = f'const char *value = {prefix}"tag(\n)ta\\\ng"\n)tag";'
    control = src.replace(")ta\\", ")taX")
    expected = compression.Metrics(4, 7, 2, 0, 0, 0, ((1, 0, 6), (4, 0, 1)))
    assert compression.measure("cpp", "a.cpp", src) == compression.measure("cpp", "a.cpp", control) == expected
    mixed = 'in\\\nt a;\n' + src + '\nin\\\nt b;'
    metric = compression.measure("cpp", "a.C", mixed)
    assert (metric.L, metric.T, metric.Q) == (8, 13, 6)


@pytest.mark.parametrize("source,expected", [
    (r"""const x = <p title="a\">it's</p>;""", (1, 14, 1)),
    (r'const x = <Sep by="\" />;' + "\nconst y = 1;", (2, 16, 2)),
    (r'const x = <Path dir="C:\tmp\" />;', (1, 11, 1)),
    (r"const x = <Path dir='C:\tmp\' />;", (1, 11, 1)),
    (r'const x = <Sep by={"\\"} />;', (1, 13, 1)),
])
def test_tsx_literal_metrics(source, expected):
    metric = compression.measure("jsts", "a.tsx", source)
    assert (metric.L, metric.T, metric.Q) == expected


@pytest.mark.parametrize("source", [
    r'const x = <Path dir="C:\tmp',
    'const x = <Path dir="',
    'const x = <Path dir="missing\nconst y = 1;',
    r'const x = <Sep by={"abc\"} />;',
    r'const x = <Comp<<T = "abc\">() => T> />;',
])
def test_tsx_truncated_literal_is_unavailable(tmp_path, source):
    path = "a.tsx"
    with pytest.raises(ValueError, match="^unterminated literal$"):
        compression.measure("jsts", path, source)
    snap = metric_snapshot({path: source}, "jsts")
    finding, = evaluate(tmp_path, snap, "target", [("A", path, path)])
    assert finding.rule == "goodfence-compression-unavailable" and finding.file == path


def test_tsx_attribute_does_not_mask_packing(tmp_path, capsys):
    policy = 'languages = ["jsts"]\n[size]\nwarn_lines = 95\nfail_lines = 100\ncompression = "warn"\n'
    git_init_and_commit(tmp_path, {CFG: policy})
    invoke(capsys, tmp_path, "init")
    git_commit_all(tmp_path, "protect")
    git_run(tmp_path, "switch", "-c", "pr")
    source = r'const x = <Path dir="C:\tmp\" />;' + "\n" + "a(); b(); c();\n" * 93
    (tmp_path / "packed.tsx").write_text(source)
    git_commit_all(tmp_path, "pack TSX statements")
    out, _ = invoke(capsys, tmp_path, *CI)
    assert "goodfence-file-compression" in out and "packed.tsx" in out
    assert "goodfence-compression-unavailable" not in out


_OPTIONAL_IMPORT = "import M\n#if A\n;\n#endif\n"


@pytest.mark.parametrize("middle", [
    "#if B\n;\n#endif\n",
    "#if B\nint x;\n#endif\n",
    "#if B\n#if C\n;\n#endif\n#endif\n",
    "#if B\nint x;\n#else\nint y;\n#endif\n",
])
def test_optional_terminator_survives_later_groups(middle):
    source = _OPTIONAL_IMPORT + middle + ".sub;"
    assert scan_cpp_ops(source) == ((), (ErrorFact("cpp-incomplete-declaration", 1),))


def test_optional_module_terminator_preserves_intervening_include():
    source = 'export module M\n#if A\n;\n#endif\n#if B\n;\n#endif\n#include "h"\n#if C\nint x;\n#endif\n:part;'
    ops, errors = scan_cpp_ops(source)
    assert errors == (ErrorFact("cpp-incomplete-declaration", 1),)
    assert [(op.form, op.literal_or_none) for op in ops] == [("cpp-include", "h")]


@pytest.mark.parametrize("branch", ["else", "elif C"])
def test_optional_terminator_reaches_later_sibling(branch):
    source = _OPTIONAL_IMPORT + f"#if B\nint x;\n#{branch}\n.sub;\n#endif\n"
    assert scan_cpp_ops(source) == ((), (ErrorFact("cpp-incomplete-declaration", 1),))


@pytest.mark.parametrize("tail", [
    "#if B\n;\n#endif\n.sub;\n#endif\n",
    "#else\nint y;\n#endif\n.sub;\n",
    "#elif OTHER\nint y;\n#else\nint z;\n#endif\n:part;\n",
])
def test_optional_terminator_in_outer_arm(tail):
    source = "#if OUTER\n" + _OPTIONAL_IMPORT + tail
    assert scan_cpp_ops(source) == ((), (ErrorFact("cpp-incomplete-declaration", 2),))


@pytest.mark.parametrize("source", [
    "#if OUTER\n" + _OPTIONAL_IMPORT + "#else\n[[nodiscard]] int f();\n#endif\nint z;\n",
    "#if OUTER\n" + _OPTIONAL_IMPORT + "#elif B\n[[nodiscard]] int f();\n#endif\nint z;\n",
    _OPTIONAL_IMPORT + "int x;\n[[nodiscard]] int f();\n",
])
def test_optional_terminator_excludes_unrelated_attributes(source):
    ops, errors = scan_cpp_ops(source)
    assert not errors and [(op.form, op.operand) for op in ops] == [("cpp-module-import", "M")]
