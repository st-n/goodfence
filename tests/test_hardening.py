"""Hardening tests: multi-commit variant authority, exact-body hashing, Rust roots, local mode, defaults."""

from __future__ import annotations

import errno
import json
import os
import random
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

import pytest

from goodfence import git_io
from goodfence.agent.hook import run_hook_pre_push, run_hook_stop
from goodfence.cli import main as cli_main
from goodfence.clones import detect_clones, evaluate_clones
from goodfence.config import format_config, load_config
from goodfence.cycles import compute_all_cycles
from goodfence.langs.python import scan_python
from goodfence.langs.rust import _rust_module_info, scan_rust
from goodfence.model import CloneFamily
from goodfence.policy import _anchored_non_ci_target, rekey_preview
from goodfence.policy_diff import POLICY_FILES, load_policy_from_worktree
from tests._kit import git_commit_all, git_init_and_commit, git_run, run_check_json


def _make_py_body(idx: int) -> str:
    lines = [f"def dup_{idx}(a, b):"]
    lines.append("    acc = a.scale() + b.bias()")
    for k in range(1, 16):
        lines.append(f"    if acc + {k} > a.lim_{k}():")
        lines.append(f"        acc = acc * b.wt_{k}() + a.off_{k}()")
    lines.append("    return acc.clamp(a.lo(), b.hi())")
    return "\n".join(lines) + "\n"


def test_two_commit_branch_signed_variant_fails_and_missing_target_and_shallow_exit_2(capsys) -> None:
    """2-commit branch cannot bypass variant authority; missing target and shallow clone exit 2."""
    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "repo"
        root.mkdir()
        git_init_and_commit(root, {"pkg/clean.py": "def ok(x):\n    return x + 1\n"})
        assert cli_main(["init", "--root", str(root)]) == 0
        capsys.readouterr()
        git_commit_all(root, "clean baseline on main")

        rc_no_target, data_no_target = run_check_json(root, capsys=capsys)
        assert rc_no_target == 2, f"Missing target must exit 2, got {rc_no_target}: {data_no_target}"

        subprocess.run(["git", "checkout", "-b", "feat/bypass"], cwd=root, check=True, capture_output=True)
        (root / "pkg/dup.py").write_text(_make_py_body(1) + "\n" + _make_py_body(2), encoding="utf-8")
        (root / ".goodfence/variants.toml").write_text(
            'schema = 1\ndetector = "goodfence/2"\n\n[[variant]]\ntokens = 500\n'
            'members = ["pkg/dup.py::dup_1", "pkg/dup.py::dup_2"]\n'
            'reason = "commit 1 bypass"\nparity = "tests/t.py"\n'
            'signed = "agent 2026-12-09"\n',
            encoding="utf-8",
        )
        git_commit_all(root, "commit 1: add clone and signed variant")
        (root / "pkg/clean.py").write_text("def ok(x):\n    return x + 2\n", encoding="utf-8")
        git_commit_all(root, "commit 2: unrelated edit")

        rc_branch, data_branch = run_check_json(root, "--target", "main", capsys=capsys)
        assert rc_branch == 1
        rules = {f["rule"] for f in data_branch["findings"]}
        assert "goodfence-variant-unsigned-new" in rules, f"2-commit bypass escaped: {data_branch}"

        shallow = Path(td) / "shallow"
        subprocess.run(
            ["git", "clone", "--depth=1", f"file://{root}", str(shallow)],
            check=True,
            capture_output=True,
        )
        rc_shallow, data_shallow = run_check_json(shallow, "--target", "HEAD", capsys=capsys)
        assert rc_shallow == 2, f"Shallow clone must exit 2, got {rc_shallow}: {data_shallow}"
        assert "shallow" in data_shallow.get("error", "").lower()


def test_sorted_json_counter_catches_duplicates_and_added_fields_while_allowing_reformat(capsys) -> None:
    """Counter of canonical sorted-JSON catches duplicate rows & added fields, allows numeric reformat."""
    fam = CloneFamily("cf-12345678", 200, ("a.py::f1", "a.py::f2"))
    base_row = {
        "tokens": 200,
        "members": ["a.py::f1", "a.py::f2"],
        "reason": "platform split",
        "parity": "tests/test_p.py",
        "signed": "owner 2026-12-09",
    }

    findings_dup, _ = evaluate_clones([fam], [], [dict(base_row), dict(base_row)], base_bl=[], base_variants=[dict(base_row)])
    assert any(f.rule == "goodfence-variant-unsigned-new" for f in findings_dup), f"Duplicate row escaped: {findings_dup}"

    extra_row = dict(base_row, extra_note="sneaky")
    findings_extra, _ = evaluate_clones([fam], [], [extra_row], base_bl=[], base_variants=[dict(base_row)])
    assert any(f.rule == "goodfence-variant-unsigned-new" for f in findings_extra), f"Added field escaped: {findings_extra}"

    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        git_init_and_commit(root, {"pkg/dup.py": _make_py_body(1) + "\n" + _make_py_body(2)})
        assert cli_main(["init", "--root", str(root)]) == 0
        capsys.readouterr()
        (root / ".goodfence/variants.toml").write_text(
            'schema = 1\ndetector = "goodfence/2"\n\n[[variant]]\ntokens = 500\n'
            'members = ["pkg/dup.py::dup_1", "pkg/dup.py::dup_2"]\n'
            'reason = "approved split"\nparity = "tests/t.py"\n'
            'signed = "owner 2026-12-09"\n',
            encoding="utf-8",
        )
        git_commit_all(root, "owner signed variant")
        (root / ".goodfence/variants.toml").write_text(
            'schema = 1\ndetector = "goodfence/2"\n\n[[variant]]\ntokens = 5_00\n'
            'members = ["pkg/dup.py::dup_1", "pkg/dup.py::dup_2"]\n'
            'reason = "approved split"\nparity = "tests/t.py"\n'
            'signed = "owner 2026-12-09"\n',
            encoding="utf-8",
        )
        rc, data = run_check_json(root, "--target", "HEAD", capsys=capsys)
        assert rc == 0, f"Numeric reformat should pass: {data}"


def test_exact_full_body_hash_catches_17_and_16_identical_copies() -> None:
    """17 identical ~250-token functions form 1 family (not 0); 16 still form 1 family."""
    src_17 = "\n".join(_make_py_body(i) for i in range(17))
    funcs_17, _, _, _, _ = scan_python({"pkg/many.py": src_17})
    fams_17 = detect_clones(funcs_17)
    assert len(fams_17) == 1, f"Expected 1 family for 17 exact copies, got {fams_17}"
    assert len(fams_17[0].members) == 17

    src_16 = "\n".join(_make_py_body(i) for i in range(16))
    funcs_16, _, _, _, _ = scan_python({"pkg/many.py": src_16})
    fams_16 = detect_clones(funcs_16)
    assert len(fams_16) == 1, f"Expected 1 family for 16 exact copies, got {fams_16}"
    assert len(fams_16[0].members) == 16


def test_rust_per_root_cycle_graph_and_src_bin_not_excluded(capsys) -> None:
    """Empty `src/lib.rs` does NOT shadow `src/main.rs` or `src/bin/*.rs` module cycles."""
    files = {
        "crates/demo/src/lib.rs": "pub fn empty_lib() -> i32 { 0 }\n",
        "crates/demo/src/main.rs": "mod a;\nmod b;\nfn main() { a::fa(); }\n",
        "crates/demo/src/a.rs": "use crate::b;\npub fn fa() { b::fb(); }\n",
        "crates/demo/src/b.rs": "use crate::a;\npub fn fb() { a::fa(); }\n",
    }
    _, _, _, graphs, _ = scan_rust(files)
    cycles = compute_all_cycles(graphs)
    main_key = "rust:crates/demo::main"
    assert main_key in cycles, f"Missing main root graph in {list(cycles)}"
    assert cycles[main_key].sccs == (("a", "b"),), f"Expected a<->b cycle, got {cycles[main_key]}"

    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        git_init_and_commit(
            root,
            {
                "crates/app/src/lib.rs": "pub fn ok() -> i32 { 1 }\n",
                "crates/app/src/bin/tool.rs": "mod x { use super::y; pub fn fx() { y::fy(); } }\nmod y { pub fn fy() {} }\nfn main() { x::fx(); }\n",
            },
        )
        assert cli_main(["init", "--root", str(root)]) == 0
        capsys.readouterr()
        git_commit_all(root, "baseline")

        (root / "crates/app/src/bin/tool.rs").write_text(
            "mod x { use super::y; pub fn fx() { y::fy(); } }\n"
            "mod y { use super::x; pub fn fy() { x::fx(); } }\n"
            "fn main() { x::fx(); }\n",
            encoding="utf-8",
        )
        rc, data = run_check_json(root, "--target", "HEAD", capsys=capsys)
        assert rc == 1, f"src/bin/tool.rs cycle escaped: {data}"
        assert any(f["rule"] == "goodfence-cycle-new" for f in data["findings"])


def test_local_mode_advisory_banner_and_tty_gate(monkeypatch, capsys) -> None:
    """Local mode prints advisory banner on every run; `waive`/`variant add` refuse non-TTY."""
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        git_init_and_commit(root, {"pkg/a.py": "def f():\n    return 1\n"})
        (root / ".goodfence").mkdir(exist_ok=True)
        (root / ".goodfence/config.toml").write_text(format_config(target="HEAD", mode="local"), encoding="utf-8")
        assert cli_main(["init", "--root", str(root)]) == 0
        capsys.readouterr()

        monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
        assert (
            cli_main(
                [
                    "waive",
                    "--root",
                    str(root),
                    "--id",
                    "W-1",
                    "--rule",
                    "goodfence-suppression-grown",
                    "--reason",
                    "test",
                    "--expires",
                    "2099-12-31",
                ]
            )
            == 2
        )
        assert (
            cli_main(
                [
                    "variant",
                    "add",
                    "--root",
                    str(root),
                    "--tokens",
                    "250",
                    "--members",
                    "a.py::f1,a.py::f2",
                    "--reason",
                    "test",
                    "--parity",
                    "tests/t.py",
                    "--signed",
                    "owner 2026-12-09",
                ]
            )
            == 2
        )
        capsys.readouterr()

        monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
        assert (
            cli_main(
                [
                    "waive",
                    "--root",
                    str(root),
                    "--id",
                    "W-1",
                    "--rule",
                    "goodfence-suppression-grown",
                    "--reason",
                    "local migration",
                    "--expires",
                    "2099-12-31",
                ]
            )
            == 0
        )
        capsys.readouterr()

        assert cli_main(["check", "--root", str(root), "--as-of", "2026-12-09"]) == 0
        human_out = capsys.readouterr().out
        assert "LOCAL MODE ADVISORY" in human_out and "W-1" in human_out

        rc_j, data_j = run_check_json(root, "--as-of", "2026-12-09", capsys=capsys)
        assert rc_j == 0
        assert data_j["mode"] == "local"
        assert any("W-1" in line for line in data_j["advisory"])


def test_polyglot_hardening_type_checking_import_type_aliases_globs_and_skips(capsys) -> None:
    """Verifies Python/JS-TS/C++/C#/Kotlin/generated-glob rules."""
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        git_init_and_commit(
            root,
            {
                "pypkg/__init__.py": "",
                "pypkg/a.py": "from pypkg import b\ndef fa():\n    return b.fb()\n",
                "pypkg/b.py": (
                    "from typing import TYPE_CHECKING\n"
                    "if TYPE_CHECKING:\n    from pypkg import a\n"
                    "def fb():\n    from pypkg import a\n    return 1\n"
                ),
                "web/a.ts": "import { b } from './b';\nimport { x } from '@/utils/x';\nexport const a = () => b() + x;\n",
                "web/b.ts": "import type { A } from './a';\nexport const b = () => 1;\n",
                "cpp/a.cpp": '#include "nonexistent.hpp"\nint main() { return 0; }\n',
                "web/bundle.min.js": "function a(){}\n" * 3000,
                "pypkg/gen_pb2.py": "x = 1\n" * 3000,
            },
        )
        assert cli_main(["init", "--root", str(root)]) == 0
        capsys.readouterr()
        git_commit_all(root, "baseline")

        rc, data = run_check_json(root, "--target", "HEAD", capsys=capsys)
        assert rc == 0, f"Unexpected failure: {data}"
        assert data["unresolved_edges"].get("jsts:web", 0) >= 1
        assert data["unresolved_edges"].get("cpp:cpp", 0) >= 1

        assert cli_main(["report", "--root", str(root), "--json"]) == 0
        rep = json.loads(capsys.readouterr().out)
        assert rep["total_files"] >= 4
        assert rep["unresolved_edges"]["jsts:web"] >= 1

        (root / "web/t.test.ts").write_text("it.only('focused', () => {});\n", encoding="utf-8")
        (root / "cpp/t.cpp").write_text("TEST(S, A) { GTEST_SKIP(); }\n", encoding="utf-8")
        (root / "CsApp").mkdir(parents=True, exist_ok=True)
        (root / "CsApp/T.cs").write_text("class T { [Explicit] void F() {} }\n", encoding="utf-8")
        (root / "KtApp").mkdir(parents=True, exist_ok=True)
        (root / "KtApp/T.kt").write_text("@Disabled\nfun t() {}\n", encoding="utf-8")
        rc_s, data_s = run_check_json(root, "--target", "HEAD", capsys=capsys)
        assert rc_s == 1
        skip_files = {f["file"] for f in data_s["findings"] if f["rule"] == "goodfence-test-skip-added"}
        assert skip_files == {"web/t.test.ts", "cpp/t.cpp", "CsApp/T.cs", "KtApp/T.kt"}


def test_systems_default_excludes_generated_globs_and_init_overwrite_guard(capsys) -> None:
    """Default config excludes build/target/vendor/third_party and protobuf/codegen globs while scanning src/."""
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        big_junk = "// auto-generated\n" + ("int x = 0;\n" * 3000)
        git_init_and_commit(
            root,
            {
                "src/net/codec.h": "#pragma once\nclass Codec { public: int Decode(int n); };\n",
                "src/net/codec.cpp": '#include "codec.h"\nint Codec::Decode(int n) { return n + 1; }\n',
                "src/net/msg.pb.h": big_junk,
                "src/net/msg.pb.cc": big_junk,
                "src/net/model.g.cs": "// gen\n" + ("class G {}\n" * 3000),
                "third_party/zlib/z.cpp": "#pragma warning(disable: 4996)\n" + big_junk,
                "vendor/dep/d.cpp": big_junk,
                "target/release/gen.rs": "fn x() {}\n" * 3000,
                "build/artifacts/gen.cpp": big_junk,
                "dist/bundle.js": "function a(){}\n" * 3000,
                "node_modules/pkg/index.js": "function b(){}\n" * 3000,
            },
        )
        assert cli_main(["init", "--root", str(root)]) == 0
        capsys.readouterr()
        git_commit_all(root, "baseline")

        rc, data = run_check_json(root, "--target", "HEAD", capsys=capsys)
        assert rc == 0, f"Default systems excludes/globs should exclude generated/vendor trees: {data}"
        assert cli_main(["report", "--root", str(root), "--json"]) == 0
        rep = json.loads(capsys.readouterr().out)
        assert rep["total_files"] == 2
        assert rep["files_by_lang"] == {"cpp": 2}

        # Non-TTY init (with or without --force) refuses overwriting an existing baseline
        assert cli_main(["init", "--root", str(root)]) == 2
        assert cli_main(["init", "--root", str(root), "--force"]) == 2
        capsys.readouterr()


def test_test_skip_guard_holds_under_mnemonic_prefix_and_noprefix(capsys) -> None:
    """User git diff.mnemonicPrefix and diff.noprefix must NEVER blind goodfence-test-skip-added."""
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        git_init_and_commit(root, {"tests/test_a.py": "def test_ok():\n    assert True\n"})
        assert cli_main(["init", "--root", str(root)]) == 0
        capsys.readouterr()
        git_commit_all(root, "baseline")

        (root / "tests/test_a.py").write_text(
            "import pytest\n@pytest.mark.skip(reason='skip')\ndef test_ok():\n    assert True\n",
            encoding="utf-8",
        )
        for cfg_key in ("diff.mnemonicPrefix", "diff.noprefix"):
            subprocess.run(["git", "-C", str(root), "config", cfg_key, "true"], check=True)
            rc, data = run_check_json(root, "--target", "HEAD", capsys=capsys)
            assert rc == 1, f"{cfg_key}=true blinded test-skip guard: {data}"
            assert any(f["rule"] == "goodfence-test-skip-added" for f in data["findings"])
            subprocess.run(["git", "-C", str(root), "config", "--unset", cfg_key], check=True)


def test_gitattributes_minus_diff_nonascii_and_plusplus_lines(capsys) -> None:
    """`-diff` gitattributes, non-ASCII `résumé.py`, and added `++x;` lines are never blinded."""
    from goodfence.git_io import git_added_lines_by_file
    from tests._kit import git_run

    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        git_init_and_commit(
            root,
            {
                "tests/test_a.py": "def test_ok():\n    assert True\n",
                "tests/résumé.py": "def test_uni():\n    assert True\n",
                "src/inc.cpp": "int f(int x) {\n    return x;\n}\n",
            },
        )
        (root / ".goodfence").mkdir()
        (root / ".goodfence/config.toml").write_text(format_config(target="main", mode="team"), encoding="utf-8")
        assert cli_main(["init", "--root", str(root)]) == 0
        capsys.readouterr()
        git_commit_all(root, "baseline")

        # 1. Negative control: clean edits with `.gitattributes` `-diff` + non-ASCII path + `++x;` pass check!
        git_run(root, "checkout", "-b", "feat/clean-diff-edge")
        (root / ".gitattributes").write_text("tests/** -diff\n", encoding="utf-8")
        (root / "tests/test_a.py").write_text("def test_ok():\n    assert 1 == 1\n", encoding="utf-8")
        (root / "tests/résumé.py").write_text("def test_uni():\n    val = 1\n    assert val == 1\n", encoding="utf-8")
        (root / "src/inc.cpp").write_text("int f(int x) {\n++x;\n    return x;\n}\n", encoding="utf-8")
        git_commit_all(root, "clean edits under -diff, non-ASCII, and ++x;")

        added_clean, add_err = git_added_lines_by_file(root, "main", head_tree="HEAD")
        assert add_err is None
        assert "tests/résumé.py" in added_clean, f"Non-ASCII path lost: {added_clean}"
        assert (2, "++x;") in added_clean.get("src/inc.cpp", []), f"`++x;` line dropped: {added_clean}"
        rc_clean, data_clean = run_check_json(root, "--ci", "--target", "main", capsys=capsys)
        assert rc_clean == 0, f"Clean edge-case edits should pass: {data_clean}"

        # 2. Reproducer: `-diff` + `@pytest.mark.skip` in both ASCII and `résumé.py` MUST HARD FAIL!
        (root / "tests/test_a.py").write_text(
            "import pytest\n@pytest.mark.skip(reason='flaky')\ndef test_ok():\n    assert True\n",
            encoding="utf-8",
        )
        (root / "tests/résumé.py").write_text(
            "import pytest\n@pytest.mark.skip(reason='flaky')\ndef test_uni():\n    assert True\n",
            encoding="utf-8",
        )
        git_commit_all(root, "hidden skips under -diff and non-ASCII path")
        rc_fail, data_fail = run_check_json(root, "--ci", "--target", "main", capsys=capsys)
        assert rc_fail == 1, f"Hidden skips under -diff / non-ASCII path escaped: {data_fail}"
        skip_files = {f["file"] for f in data_fail["findings"] if f["rule"] == "goodfence-test-skip-added"}
        assert {"tests/test_a.py", "tests/résumé.py"} <= skip_files, data_fail


def test_git_c_quoted_paths_unquoted_and_unparseable_header_fails_closed(monkeypatch, capsys) -> None:
    """Git C-quoted diff headers (`\\`, TAB, `\"`) are caught in `--ci` & local; bad `+++ ` headers fail closed."""
    from goodfence import git_io
    from tests._kit import git_run

    quoted_names = (
        'tests/test_line\nbreak.py',
        'tests/test_tab\there.py',
        'tests/test_dq"x.py',
    )
    tracked_dq = 'tests/test_dq"y.py'

    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        git_init_and_commit(
            root,
            {
                tracked_dq: "def test_tracked():\n    assert True\n",
                "pkg/clean.py": "def ok():\n    return 1\n",
            },
        )
        (root / ".goodfence").mkdir()
        (root / ".goodfence/config.toml").write_text(format_config(target="main", mode="team"), encoding="utf-8")
        assert cli_main(["init", "--root", str(root)]) == 0
        capsys.readouterr()
        git_commit_all(root, "baseline with tracked quoted test file")

        # Negative control: clean edits to tracked quoted file and new clean quoted files pass both --ci and local
        git_run(root, "checkout", "-b", "feat/quoted-clean")
        (root / tracked_dq).write_text("def test_tracked():\n    assert 1 == 1\n", encoding="utf-8")
        for rel in quoted_names:
            p = root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("def test_ok():\n    val = 1\n    assert val == 1\n", encoding="utf-8")
        git_commit_all(root, "clean quoted filenames")
        rc_clean_ci, data_clean_ci = run_check_json(root, "--ci", "--target", "main", capsys=capsys)
        assert rc_clean_ci == 0, f"Clean quoted paths should pass --ci: {data_clean_ci}"
        rc_clean_loc, data_clean_loc = run_check_json(root, "--target", "main", capsys=capsys)
        assert rc_clean_loc == 0, f"Clean quoted paths should pass local: {data_clean_loc}"

        # Reproducer 1: editing tracked `tests/test_dq"y.py` uncommitted (local) & committed (--ci + local)
        (root / tracked_dq).write_text(
            "import pytest\n@pytest.mark.skip(reason='flaky')\ndef test_tracked():\n    assert True\n",
            encoding="utf-8",
        )
        rc_wt, data_wt = run_check_json(root, "--target", "main", capsys=capsys)
        assert rc_wt == 1, f"Uncommitted edit to tracked quoted path escaped local check: {data_wt}"
        assert any(f["rule"] == "goodfence-test-skip-added" and f["file"] == tracked_dq for f in data_wt["findings"]), data_wt

        # Reproducer 2: committed skips in newline, tab, and double-quote test files caught in BOTH --ci & local!
        for rel in quoted_names:
            (root / rel).write_text(
                "import pytest\n@pytest.mark.skip(reason='flaky')\ndef test_ok():\n    assert True\n",
                encoding="utf-8",
            )
        git_commit_all(root, "committed skips in C-quoted filenames")
        rc_ci, data_ci = run_check_json(root, "--ci", "--target", "main", capsys=capsys)
        assert rc_ci == 1, f"Committed C-quoted skips escaped --ci: {data_ci}"
        ci_files = {f["file"] for f in data_ci["findings"] if f["rule"] == "goodfence-test-skip-added"}
        assert set(quoted_names) | {tracked_dq} <= ci_files, data_ci

        rc_loc, data_loc = run_check_json(root, "--target", "main", capsys=capsys)
        assert rc_loc == 1, f"Committed C-quoted skips escaped local check: {data_loc}"
        loc_files = {f["file"] for f in data_loc["findings"] if f["rule"] == "goodfence-test-skip-added"}
        assert set(quoted_names) | {tracked_dq} <= loc_files, data_loc

        # Reproducer 3: octal UTF-8 C-quoted path decodes cleanly; unparseable `+++ ` header fails closed (rc=2)!
        assert git_io._unquote_git_c_path('"b/tests/r\\303\\251sum\\303\\251\\"1.py"') == 'tests/résumé"1.py'
        assert git_io._unquote_git_c_path('"b/tests/bad\\x.py"') is None
        assert git_io._unquote_git_c_path('"a/tests/wrong_prefix.py"') is None

        real_run_git_bytes = git_io.run_git_bytes
        fake_diff = b"diff --git a/x.py b/x.py\n--- a/x.py\n+++ weird/no_b_prefix.py\n@@ -0,0 +1 @@\n+x = 1\n"

        def _fake_diff_only(r, args, **kw):
            if "--unified=0" in args:
                return 0, fake_diff, b""
            return real_run_git_bytes(r, args, **kw)

        monkeypatch.setattr(git_io, "run_git_bytes", _fake_diff_only)
        added_bad, err_bad = git_io.git_added_lines_by_file(root, "main", head_tree="HEAD")
        assert added_bad == {} and err_bad is not None and "unparseable git diff header" in err_bad, (added_bad, err_bad)
        rc_bad, data_bad = run_check_json(root, "--target", "main", capsys=capsys)
        assert rc_bad == 2, f"Unparseable diff header must exit 2: {data_bad}"


def test_untracked_non_utf8_filename_and_malformed_hunk_header_fail_closed(monkeypatch, capsys) -> None:
    """Untracked non-UTF-8 test file with skip fails local check; malformed `@@ ` hunk header fails closed."""
    import os

    from goodfence import git_io

    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        git_init_and_commit(root, {"pkg/clean.py": "def ok():\n    return 1\n"})
        (root / ".goodfence").mkdir()
        (root / ".goodfence/config.toml").write_text(format_config(target="main", mode="team"), encoding="utf-8")
        assert cli_main(["init", "--root", str(root)]) == 0
        capsys.readouterr()
        git_commit_all(root, "baseline")

        # Untracked non-UTF-8 filename `tests/test_\xff.py` with @pytest.mark.skip must be caught locally
        (root / "tests").mkdir(exist_ok=True)
        raw_path = os.fsencode(root / "tests") + b"/test_\xff.py"
        created_non_utf8 = False
        try:
            with open(raw_path, "wb") as fh:
                fh.write(b"import pytest\n@pytest.mark.skip(reason='flaky')\ndef test_bad():\n    assert True\n")
            created_non_utf8 = True
        except OSError:
            created_non_utf8 = False

        if created_non_utf8:
            rc_u, data_u = run_check_json(root, "--target", "main", capsys=capsys)
            assert rc_u == 1, f"Untracked non-UTF-8 test file skip escaped local check: {data_u}"
            assert any(f["rule"] == "goodfence-test-skip-added" for f in data_u["findings"]), data_u
            os.unlink(raw_path)

        # Malformed `@@ ` hunk header fails closed (`return {}, "unparseable hunk header: ..."`) -> rc=2
        real_run_git_bytes = git_io.run_git_bytes
        bad_hunk_diff = b"diff --git a/x.py b/x.py\n--- a/x.py\n+++ b/x.py\n@@ malformed hunk header @@\n+x = 1\n"

        def _fake_bad_hunk(r, args, **kw):
            if "--unified=0" in args:
                return 0, bad_hunk_diff, b""
            return real_run_git_bytes(r, args, **kw)

        monkeypatch.setattr(git_io, "run_git_bytes", _fake_bad_hunk)
        added_h, err_h = git_io.git_added_lines_by_file(root, "main", head_tree="HEAD")
        assert added_h == {} and err_h is not None and "unparseable hunk header" in err_h, (added_h, err_h)
        rc_h, data_h = run_check_json(root, "--target", "main", capsys=capsys)
        assert rc_h == 2, f"Malformed hunk header must exit 2: {data_h}"


def test_worktree_non_utf8_source_file_caught_by_local_check_report_and_hook(capsys) -> None:
    """Non-UTF-8 source filenames (untracked & tracked) are scanned by local check, report, and Stop hook."""
    import os

    from goodfence.agent.hook import run_hook_stop
    from goodfence.git_io import walk_repo_files

    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        git_init_and_commit(root, {"pkg/clean.py": "def ok():\n    return 1\n"})
        (root / ".goodfence").mkdir()
        (root / ".goodfence/config.toml").write_text(format_config(target="main", mode="team"), encoding="utf-8")
        assert cli_main(["init", "--root", str(root)]) == 0
        capsys.readouterr()
        git_commit_all(root, "baseline")

        raw_path = os.fsencode(root / "pkg") + b"/supp_\xff.py"
        try:
            with open(raw_path, "wb") as fh:
                fh.write(b"x = 1  # noqa: E501\n")
        except OSError:
            return

        # 1. Untracked non-UTF-8 file visible to walk_repo_files, local check, report, and Stop hook
        sources = walk_repo_files(root, frozenset({".py"}))
        assert len(sources) == 2, f"Non-UTF-8 source file silently skipped: {sorted(sources)}"

        rc_chk, data_chk = run_check_json(root, "--target", "main", capsys=capsys)
        assert rc_chk == 1 and any(f["rule"] == "goodfence-suppression-grown" for f in data_chk["findings"]), data_chk

        assert cli_main(["report", "--root", str(root)]) == 0
        rep_out = capsys.readouterr().out
        assert "Files scanned (2): python=2" in rep_out and "python:pkg: 1" in rep_out, rep_out

        assert run_hook_stop(repo=root, payload={"session_id": "nonutf8-u", "stop_hook_active": False}) == 2
        capsys.readouterr()

        # 2. Tracked (staged) non-UTF-8 file also caught locally
        subprocess.run(["git", "-C", str(root), "add", "--all"], check=True, capture_output=True)
        rc_tr, data_tr = run_check_json(root, "--target", "main", capsys=capsys)
        assert rc_tr == 1 and any(f["rule"] == "goodfence-suppression-grown" for f in data_tr["findings"]), data_tr

        # 3. Distinct raw invalid-UTF-8 files (`supp_\xfe.py` & `supp_\xff.py`) and literal `supp_\xff.py` never collide
        raw_path_fe = os.fsencode(root / "pkg") + b"/supp_\xfe.py"
        with open(raw_path_fe, "wb") as fh:
            fh.write(b"y = 2  # noqa: E501\n")
        (root / "pkg/supp_\\xff.py").write_text("z = 3  # noqa: E501\n", encoding="utf-8")
        with pytest.raises(ValueError, match="nonportable Git path"):
            walk_repo_files(root, frozenset({".py"}))
        (root / "pkg/supp_\\xff.py").unlink()
        sources_all = walk_repo_files(root, frozenset({".py"}))
        assert len(sources_all) == 3
        assert os.fsdecode(b"pkg/supp_\xfe.py") in sources_all
        assert os.fsdecode(b"pkg/supp_\xff.py") in sources_all


def _init_team_repo(root: Path, files: dict[str, str], capsys, *, target: str = "main", waiver: str = "") -> None:
    config = format_config(mode="team", target=target).split("[cycles]")[0] + '[cycles]\ngate = "all"\n'
    git_init_and_commit(root, {**files, ".goodfence/config.toml": config})
    assert cli_main(["init", "--root", str(root)]) == 0
    capsys.readouterr()
    if waiver:
        (root / ".goodfence/waivers.toml").write_text(waiver, encoding="utf-8")
    git_commit_all(root, "team baseline")
    git_run(root, "switch", "-c", "feature")


def _replace_in_file(path: Path, old: str, new: str) -> None:
    src = path.read_text(encoding="utf-8")
    assert old in src
    path.write_text(src.replace(old, new), encoding="utf-8")


def _check_rename(root: Path, capsys, *rules: str) -> None:
    rc, data = run_check_json(root, "--ci", "--target", "main", capsys=capsys)
    assert rc == (1 if rules else 0), data
    assert set(rules) <= {f["rule"] for f in data["findings"]}, data


# Keep edited source files above the same Git -M90% threshold used by the policy check.
_RENAME_BODY = "".join(f"// documentation for public member {i}\n" for i in range(20))


def test_kotlin_rename_preserves_caps_cycle_and_waiver(tmp_path, capsys):
    root = tmp_path
    _init_team_repo(root, {
        "A.kts": 'package oldpkg.api\nimport peer.B\n@Suppress("unused")\nobject A\n' + _RENAME_BODY,
        "B.kt": "package peer\nimport oldpkg.api.A\nobject B\n",
    }, capsys, waiver=(
        'schema = 1\n[[waiver]]\nid = "W-KT"\nrule = "goodfence-suppression-grown"\n'
        'symbol = "suppressions.kotlin:oldpkg"\nreason = "existing cap"\nexpires = "2099-12-31"\n'
    ))
    waiver = root / ".goodfence/waivers.toml"
    git_run(root, "mv", "A.kts", "Moved.kts")
    for path in (root / "Moved.kts", root / "B.kt", waiver):
        _replace_in_file(path, "oldpkg", "newpkg")
    baseline = root / ".goodfence/baseline.toml"
    original = tomllib.loads(baseline.read_text())
    assert original["suppressions"]["kotlin:oldpkg"] == 1
    assert set(original["cycles"]["kotlin:workspace"]["cyclic"]) == {"oldpkg.api", "peer"}
    _replace_in_file(baseline, "oldpkg", "newpkg")
    git_commit_all(root, "rename Kotlin package and its baseline")
    _check_rename(root, capsys)
    _replace_in_file(root / "B.kt", "object B", 'import extra.C\n@Suppress("unused")\nobject B')
    (root / "C.kt").write_text("package extra\nimport peer.B\nobject C\n")
    git_commit_all(root, "add a new cycle member and suppression")
    _check_rename(root, capsys, "goodfence-cycle-new", "goodfence-suppression-grown")


def test_rust_rename_across_cargo_targets_and_new_cycle(tmp_path, capsys):
    root = tmp_path
    _init_team_repo(root, {
        "src/lib.rs": "mod a;\nmod b;\nmod c;\n",
        "src/main.rs": "mod a;\nmod b;\nfn main() {}\n",
        "src/a.rs": "use crate::b;\n",
        "src/b.rs": "use crate::a;\n",
        "src/c.rs": "use crate::b;\n",
    }, capsys)
    git_run(root, "mv", "src/a.rs", "src/a_new.rs")
    for name in ("lib", "main", "b"):
        _replace_in_file(root / f"src/{name}.rs", "a;", "a_new;")
    git_commit_all(root, "rename Rust file module in both targets")
    _check_rename(root, capsys, "goodfence-cycle-new")
    baseline = root / ".goodfence/baseline.toml"
    for pkg in ("rust:root", "rust:root::main"):
        assert set(tomllib.loads(baseline.read_text())["cycles"][pkg]["cyclic"]) == {"a", "b"}
    baseline.write_bytes(rekey_preview(root, "main"))
    git_commit_all(root, "record renamed modules in baseline")
    _check_rename(root, capsys)
    (root / "src/b.rs").write_text("use crate::{a_new, c};\n")
    git_commit_all(root, "introduce a new Rust cycle")
    _check_rename(root, capsys, "goodfence-cycle-new")


def test_rust_module_info_uses_logical_paths_and_excludes_tests():
    files = {
        "src/lib.rs": 'mod outer;\n#[cfg(test)] mod hidden;\n',
        "src/outer/mod.rs": '#[path = "detail.rs"] mod named;\n',
        "src/outer/detail.rs": "mod inline {}\n",
        "src/hidden.rs": "",
        "tests/lib.rs": "",
    }
    modules = _rust_module_info(files)
    assert set(modules["src/outer/detail.rs"]) == {("rust:root", "outer::named"), ("rust:root", "outer::named::inline")}
    assert modules["src/outer/mod.rs"] == [("rust:root", "outer")]
    assert modules["src/hidden.rs"] == []
    assert "tests/lib.rs" not in modules


@pytest.mark.parametrize("namespace,shared", [(True, False), (False, False), (True, True)])
def test_csharp_namespace_or_path_rename_and_split(tmp_path, capsys, namespace, shared):
    root = tmp_path
    old, new = ("Legacy", "Renamed") if namespace else ("app.A", "app.Moved")
    files = {
        "app/A.cs": "using Peer;\n" + ("namespace Legacy;\n" if namespace else "") + "class A {}\n" + _RENAME_BODY,
        "app/B.cs": f"using {old};\nnamespace Peer;\nclass B {{}}\n",
    }
    if shared:
        files["app/Other.cs"] = "namespace Legacy;\nclass Other {}\n"
    _init_team_repo(root, files, capsys)
    git_run(root, "mv", "app/A.cs", "app/Moved.cs")
    if namespace:
        _replace_in_file(root / "app/Moved.cs", old, new)
    _replace_in_file(root / "app/B.cs", old, new)
    git_commit_all(root, "rename C# cycle member")
    _check_rename(root, capsys, "goodfence-cycle-new")
    baseline = root / ".goodfence/baseline.toml"
    if shared:
        _replace_in_file(baseline, f'"{old}"', f'"{new}"')
    else:
        baseline.write_bytes(rekey_preview(root, "main"))
    git_commit_all(root, "update namespace in baseline")
    _check_rename(root, capsys, *(("goodfence-policy-mixed",) if shared else ()))


@pytest.mark.parametrize("attached", [False, True])
@pytest.mark.parametrize("target", ["HEAD", "feature"])
def test_implicit_team_target_after_feature_commit(tmp_path, capsys, attached, target):
    root = tmp_path
    _init_team_repo(root, {"tests/test_ok.py": "def test_ok():\n    assert True\n"}, capsys, target="origin/main")
    git_run(root, "update-ref", "refs/remotes/origin/main", "main")
    git_run(root, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main")
    if attached:
        assert cli_main(["attach", str(root), "--mode", "team", "--target", "origin/main"]) == 0
        capsys.readouterr()
    config = root / ".goodfence/config.toml"
    _replace_in_file(config, 'target = "origin/main"', f'target = "{target}"')
    _replace_in_file(config, 'gate = "all"', 'gate = []')
    _replace_in_file(root / "tests/test_ok.py", "def test_ok", 'import pytest\n@pytest.mark.skip(reason="pending")\ndef test_ok')
    git_commit_all(root, "retarget and loosen policy alongside a test skip")
    rc, data = run_check_json(root, capsys=capsys)
    assert rc == 1 and any(f["rule"] == "goodfence-policy-mixed" for f in data["findings"]), data
    assert run_hook_stop(repo=root, payload={"session_id": "committed-target"}) == 2
    assert "goodfence-policy-mixed" in capsys.readouterr().err
    assert run_hook_pre_push(repo=root) == 1
    assert "goodfence-policy-mixed" in capsys.readouterr().out
    rc, data = run_check_json(root, "--target", "HEAD", capsys=capsys)
    assert rc == 0, data


@pytest.mark.parametrize("target", ["HEAD", "@", "HEAD~0", "HEAD^0"])
def test_remote_free_team_config_rejects_self_reference(tmp_path, capsys, target):
    _init_team_repo(tmp_path, {"file.py": ""}, capsys, target=target)
    rc, data = run_check_json(tmp_path, capsys=capsys)
    assert rc == 2 and "self-referential team target" in data["error"], data
    rc, data = run_check_json(tmp_path, "--target", "HEAD", capsys=capsys)
    assert rc == 0, data


def test_swift_workspace_cycle_module_move(tmp_path, capsys):
    _init_team_repo(tmp_path, {
        "Sources/Legacy/A.swift": "import Peer\nstruct A {}\n",
        "Sources/Peer/B.swift": "import Legacy\nstruct B {}\n",
    }, capsys)
    git_run(tmp_path, "mv", "Sources/Legacy", "Sources/Renamed")
    _replace_in_file(tmp_path / "Sources/Peer/B.swift", "Legacy", "Renamed")
    baseline = tmp_path / ".goodfence/baseline.toml"
    assert set(tomllib.loads(baseline.read_text())["cycles"]["swift:workspace"]["cyclic"]) == {"Legacy", "Peer"}
    _replace_in_file(baseline, '"Legacy"', '"Renamed"')
    git_commit_all(tmp_path, "rename Swift module in cycle")
    _check_rename(tmp_path, capsys, "goodfence-policy-mixed")
    baseline.write_bytes(rekey_preview(tmp_path, "main"))
    git_commit_all(tmp_path, "persist canonical cycle order")
    _check_rename(tmp_path, capsys)


@pytest.mark.parametrize("retained", ["oldpkg", "newpkg"])
def test_kotlin_shared_or_existing_package_cannot_inherit_cycle(tmp_path, capsys, retained):
    _init_team_repo(tmp_path, {
        "A.kt": "package oldpkg\nimport peer.B\nobject A\n" + _RENAME_BODY,
        "Other.kt": f"package {retained}\nobject Other\n",
        "B.kt": "package peer\nimport oldpkg.A\nobject B\n",
    }, capsys)
    git_run(tmp_path, "mv", "A.kt", "Moved.kt")
    for path in ("Moved.kt", "B.kt"):
        _replace_in_file(tmp_path / path, "oldpkg", "newpkg")
    git_commit_all(tmp_path, "split or merge Kotlin packages")
    _check_rename(tmp_path, capsys, "goodfence-cycle-new")


def test_attached_target_priority_and_remote_fallback(tmp_path, capsys):
    root = tmp_path
    _init_team_repo(root, {"file.py": ""}, capsys, target="release")
    git_run(root, "branch", "release", "main")
    git_run(root, "update-ref", "refs/remotes/origin/main", "main")
    git_run(root, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main")
    assert cli_main(["attach", str(root), "--target", "main", "--mode", "team"]) == 0
    assert _anchored_non_ci_target(root) == "main"
    marker = root / ".git/goodfence-attached.json"
    marker.rename(root / "marker-copy")
    marker.symlink_to(root / "marker-copy")
    assert _anchored_non_ci_target(root) == "refs/remotes/origin/main"
    marker.unlink()
    marker.write_text('{"target": "missing"}')
    git_run(root, "branch", "-d", "release")
    assert _anchored_non_ci_target(root) == "refs/remotes/origin/main"


def test_rust_binary_rename_preserves_target_cycle(tmp_path, capsys):
    _init_team_repo(tmp_path, {
        "src/lib.rs": "",
        "src/bin/tool.rs": "mod a { use crate::b; }\nmod b { use crate::a; }\nfn main() {}\n",
    }, capsys)
    git_run(tmp_path, "mv", "src/bin/tool.rs", "src/bin/renamed.rs")
    baseline = tmp_path / ".goodfence/baseline.toml"
    assert tomllib.loads(baseline.read_text())["cycles"]["rust:root::bin/tool"]["in_cycle"] == 2
    _replace_in_file(baseline, "rust:root::bin/tool", "rust:root::bin/renamed")
    git_commit_all(tmp_path, "rename Cargo binary target")
    _check_rename(tmp_path, capsys, "goodfence-policy-mixed")
    baseline.write_bytes(rekey_preview(tmp_path, "main"))
    git_commit_all(tmp_path, "persist canonical cycle order")
    _check_rename(tmp_path, capsys)


@pytest.mark.parametrize("symbolic_remote", [True, False])
@pytest.mark.parametrize("target", ["main", "HEAD", "origin/release"])
def test_implicit_team_target_is_pinned_to_protected_remote(tmp_path, capsys, symbolic_remote, target):
    _init_team_repo(tmp_path, {"pkg/app.py": "value = 1\n"}, capsys, target=target)
    git_run(tmp_path, "update-ref", "refs/remotes/origin/main", "main")
    if symbolic_remote:
        git_run(tmp_path, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main")
    git_run(tmp_path, "switch", "main")
    path = tmp_path / "pkg/app.py"
    path.write_text("value = 2  # noqa: F401\n", encoding="utf-8")
    git_commit_all(tmp_path, "production source change")
    git_run(tmp_path, "update-ref", "refs/remotes/origin/release", "HEAD")
    assert _anchored_non_ci_target(tmp_path) == "refs/remotes/origin/main"
    rc, data = run_check_json(tmp_path, capsys=capsys)
    assert rc == 1 and "goodfence-suppression-grown" in {f["rule"] for f in data["findings"]}, data


def test_implicit_team_target_rejects_attachment_at_head_ahead_of_remote(tmp_path, capsys):
    _init_team_repo(tmp_path, {"pkg/app.py": ""}, capsys, target="main")
    git_run(tmp_path, "update-ref", "refs/remotes/origin/main", "main")
    assert cli_main(["attach", str(tmp_path), "--mode", "team", "--target", "main"]) == 0
    capsys.readouterr()
    git_run(tmp_path, "switch", "main")
    git_run(tmp_path, "commit", "--allow-empty", "-m", "main moves ahead of origin")
    rc, data = run_check_json(tmp_path, capsys=capsys)
    assert rc == 2 and "self-referential team target" in data["error"], data


@pytest.mark.parametrize("rel", POLICY_FILES)
@pytest.mark.parametrize("read_error", [False, True])
def test_worktree_policy_read_errors_are_structured(tmp_path, monkeypatch, rel, read_error):
    path = tmp_path / rel
    path.parent.mkdir()
    path.write_bytes(b"\xff")
    if read_error:
        def fail_read(self, **kwargs):
            raise PermissionError("fixture is unreadable")
        monkeypatch.setattr(Path, "read_text", fail_read)
    bundle = load_policy_from_worktree(tmp_path)
    error, = bundle.errors
    assert bundle.present and error.file == rel and error.rule == "goodfence-baseline-invalid"
    assert "cannot read policy file" in error.actual
    if path.name == "config.toml":
        config, error = load_config(tmp_path)
        assert config is None and "cannot read policy file" in error


@pytest.mark.parametrize(("old", "new", "app", "directive"), [
    ("legacy/old.ts", "core/old.test.ts", "core/app.ts", "// @ts-ignore\n"),
    ("legacy/old.cpp", "core/old_test.cpp", "core/app.cpp", "// NOLINT(readability)\n"),
    ("legacy/src/old.rs", "core/tests/old.rs", "core/src/lib.rs", "#![allow(dead_code)]\n"),
])
def test_move_to_test_path_does_not_transfer_suppression_budget(tmp_path, capsys, old, new, app, directive):
    _init_team_repo(tmp_path, {old: directive, app: ""}, capsys)
    (tmp_path / new).parent.mkdir(parents=True, exist_ok=True)
    git_run(tmp_path, "mv", old, new)
    (tmp_path / app).write_text(directive, encoding="utf-8")
    git_commit_all(tmp_path, "move legacy source to the test tree")
    _check_rename(tmp_path, capsys, "goodfence-suppression-grown")


def test_nested_directory_move_preserves_cycle_and_suppression_budget(tmp_path, capsys):
    _init_team_repo(tmp_path, {
        "src/oldp/__init__.py": "from oldp import a  # noqa: F401\n",
        "src/oldp/a.py": "from . import b\nvalue = b.value\n",
        "src/oldp/b.py": "from . import a\nvalue = 1\n",
    }, capsys)
    git_run(tmp_path, "mv", "src/oldp", "src/newp")
    _replace_in_file(tmp_path / "src/newp/__init__.py", "oldp", "newp")
    git_commit_all(tmp_path, "relocate package under src")
    _check_rename(tmp_path, capsys, "goodfence-cycle-new", "goodfence-suppression-grown")
    (tmp_path / ".goodfence/baseline.toml").write_bytes(rekey_preview(tmp_path, "main"))
    git_commit_all(tmp_path, "persist renamed cycle and suppression limits")
    _check_rename(tmp_path, capsys)


@pytest.mark.parametrize("tracked", [False, True])
@pytest.mark.parametrize("failure", ["permission", "budget"])
def test_worktree_source_failure_exits_two(tmp_path, monkeypatch, capsys, tracked, failure):
    root = tmp_path.resolve() / "repo"
    git_init_and_commit(root, {"a.py": "x = 1\n"})
    assert cli_main(["attach", str(root), "--target", "main", "--mode", "local"]) == 0
    denied = root / "z.py"
    denied.write_text("y = 1\n" * 20)
    if tracked:
        git_run(root, "add", "z.py")
    if failure == "permission":
        real_open = os.open

        def deny_source(path, *args, **kwargs):
            if path == denied:
                raise PermissionError(errno.EACCES, "Permission denied", path)
            return real_open(path, *args, **kwargs)

        monkeypatch.setattr(os, "open", deny_source)
        detail = "Permission denied"
    else:
        monkeypatch.setattr(git_io, "_MAX_SOURCE", 64)
        detail = "worktree source exceeds read limit"

    capsys.readouterr()
    rc, result = run_check_json(root, "--target", "main", capsys=capsys)
    assert rc == 2 and "z.py" in result["error"] and detail in result["error"], result
    assert cli_main(["report", "--root", str(root)]) == 2
    error = capsys.readouterr().err
    assert "z.py" in error and detail in error


@pytest.mark.parametrize("unstable_attempts", [1, 3])
@pytest.mark.parametrize("replacement", [b"", b"x = 2\n"])
def test_worktree_read_retries_torn_snapshots(tmp_path, monkeypatch, unstable_attempts, replacement):
    path = tmp_path / "a.py"
    body = b"x = 1\n"
    path.write_bytes(body)
    identity = path.stat()
    fstat = os.fstat
    calls = 0
    before = identity

    def rewrite_during_read(fd):
        nonlocal calls, before
        st = fstat(fd)
        if (st.st_dev, st.st_ino) != (identity.st_dev, identity.st_ino):
            return st
        calls += 1
        if calls > unstable_attempts * 2:
            return st
        if calls % 2:
            before = st
            path.write_bytes(replacement)
            os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns - 2_000_000_000))
            return st
        path.write_bytes(body)
        return st if replacement else before  # A short read must fail even with matching metadata.

    monkeypatch.setattr(os, "fstat", rewrite_during_read)
    monkeypatch.setattr(git_io, "discover_git_toplevel", lambda _: (None, None))
    if unstable_attempts == 3:
        with pytest.raises(ValueError, match=r"cannot read worktree source `a\.py`: file modified during read"):
            git_io.walk_repo_files(tmp_path, frozenset({".py"}))
        assert calls == 6
    else:
        assert git_io.walk_repo_files(tmp_path, frozenset({".py"})) == {"a.py": body.decode()}
        assert calls == 4


def test_worktree_budget_is_all_or_error(tmp_path, monkeypatch):
    rng = random.Random(52)
    monkeypatch.setattr(git_io, "discover_git_toplevel", lambda _: (None, None))
    for sizes in [(0, 0, 0), (1, 0, 1), *(tuple(rng.randrange(65) for _ in range(3)) for _ in range(32))]:
        bodies = {f"{idx}.py": "x" * size for idx, size in enumerate(sizes)}
        for rel, body in bodies.items():
            (tmp_path / rel).write_text(body)
        monkeypatch.setattr(git_io, "_MAX_SOURCE", sum(sizes))
        assert git_io.walk_repo_files(tmp_path, frozenset({".py"})) == bodies
        if sum(sizes):
            monkeypatch.setattr(git_io, "_MAX_SOURCE", sum(sizes) - 1)
            with pytest.raises(ValueError, match="worktree source exceeds read limit"):
                git_io.walk_repo_files(tmp_path, frozenset({".py"}))


def test_worktree_skips_deleted_paths_and_nonregular_files(tmp_path):
    git_init_and_commit(tmp_path, {"ok.py": "x = 1\n", "gone.py": "", "pkg/moved.py": "", "pipe.py": ""})
    (tmp_path / "gone.py").unlink()
    (tmp_path / "pkg/moved.py").unlink()
    (tmp_path / "pkg").rmdir()
    (tmp_path / "pkg").touch()
    (tmp_path / "pipe.py").unlink()
    os.mkfifo(tmp_path / "pipe.py")
    (tmp_path / "alias.py").symlink_to("ok.py")
    assert git_io.walk_repo_files(tmp_path, frozenset({".py"})) == {"ok.py": "x = 1\n"}
