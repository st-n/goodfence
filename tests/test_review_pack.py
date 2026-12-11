"""Kill tests for `goodfence.review.pack` (`goodfence-pack/2`)."""

from __future__ import annotations

import os
from pathlib import Path
import stat
import subprocess

import pytest

from goodfence.review import pack as pack_mod
from goodfence.review.pack import (
    PACK_SCHEMA,
    PackGitError,
    build_evidence_pack,
    count_lines,
    encode_manifest_path,
    materialize_pack,
)
from goodfence.review.secrets import Cleared, SecretRefusal
from tests._kit import git_commit_all, git_init_and_commit, git_run


def test_non_text_logo_png_and_submodule_bump_require_nothing(tmp_path: Path) -> None:
    """`logo.png` + submodule bump (`160000` gitlink) land in `non_text[]` with `has_required=False` and `omitted=()`."""
    sub = tmp_path / "sub"
    git_init_and_commit(sub, {"lib.txt": "v1\n"}, "sub v1")
    sub_c1 = git_run(sub, "rev-parse", "HEAD").stdout.strip()
    (sub / "lib.txt").write_text("v2\n", encoding="utf-8")
    sub_c2 = git_commit_all(sub, "sub v2")

    repo = tmp_path / "repo"
    git_init_and_commit(repo, {"README.md": "hello\n"}, "init")
    # Add initial gitlink directly via update-index (no network/file-protocol submodule flags needed)
    git_run(repo, "update-index", "--add", "--cacheinfo", f"160000,{sub_c1},deps/submod")
    git_run(repo, "commit", "-m", "add gitlink")

    git_run(repo, "checkout", "-b", "feat/assets")
    (repo / "logo.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\xff\xfe")
    git_run(repo, "add", "logo.png")
    git_run(repo, "update-index", "--cacheinfo", f"160000,{sub_c2},deps/submod")
    git_run(repo, "commit", "-m", "bump submodule and add logo")

    pack = build_evidence_pack(repo, target_ref="main")
    assert pack.manifest["schema"] == PACK_SCHEMA
    assert pack.has_required is False
    assert pack.omitted == ()
    assert len(pack.non_text) == 2
    by_path = {e["path"]: e for e in pack.manifest["entries"]}
    assert by_path["deps/submod"]["kind_base"] == "gitlink"
    assert by_path["deps/submod"]["kind_head"] == "gitlink"
    assert by_path["logo.png"]["kind_base"] == "absent"
    assert by_path["logo.png"]["kind_head"] == "binary"
    assert pack.manifest["patch"] is None
    assert list(pack.files.keys()) == ["MANIFEST.json"]


def test_oversize_blob_is_never_read_and_recorded_in_omitted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Size preflight via `cat-file --batch-check` ensures an oversize blob is NEVER read and lands in `omitted[]`."""
    repo = tmp_path / "repo"
    git_init_and_commit(repo, {"small.py": "x = 1\n"}, "init")
    git_run(repo, "checkout", "-b", "feat/huge")
    (repo / "small.py").write_text("x = 2\n", encoding="utf-8")
    (repo / "huge.txt").write_bytes(b"A" * 5000)
    git_commit_all(repo, "add huge file")
    huge_oid = git_run(repo, "rev-parse", "HEAD:huge.txt").stdout.strip()

    read_oids: list[str] = []
    real_read = pack_mod.read_blobs_batch

    def _spy_read(r: Path, oids: list[str]):
        read_oids.extend(oids)
        return real_read(r, oids)

    monkeypatch.setattr(pack_mod, "read_blobs_batch", _spy_read)

    pack = build_evidence_pack(repo, target_ref="main", max_bytes=2048)
    assert huge_oid not in read_oids, f"Oversize blob {huge_oid} was read despite exceeding budget!"
    assert len(pack.omitted) == 1
    assert pack.omitted[0]["path"] == "huge.txt"
    assert pack.omitted[0]["reason"] == "budget-bytes"
    assert pack.manifest["patch"] is None


def test_literal_pathspecs_and_manifest_path_encoding_and_determinism(tmp_path: Path) -> None:
    """`[id]/page.tsx` and `@scope/pkg/a.ts` diff literally; digest is byte-identical across repeated builds."""
    repo = tmp_path / "repo"
    git_init_and_commit(
        repo,
        {
            "[id]/page.tsx": "export const p = 1;\n",
            "i/page.tsx": "export const decoy = 1;\n",
            "@scope/pkg/index.ts": "export const s = 1;\n",
            "docs/100% notes.txt": "line1\nline2",
        },
        "init",
    )
    git_run(repo, "checkout", "-b", "feat/paths")
    (repo / "[id]/page.tsx").write_text("export const p = 2;\n", encoding="utf-8")
    (repo / "@scope/pkg/index.ts").write_text("export const s = 2;\n", encoding="utf-8")
    (repo / "docs/100% notes.txt").write_text("line1\nline2\nline3", encoding="utf-8")
    git_commit_all(repo, "edit special paths")

    pack1 = build_evidence_pack(repo, target_ref="main")
    pack2 = build_evidence_pack(repo, target_ref="main")
    assert pack1.digest == pack2.digest
    assert pack1.has_required is True
    assert pack1.omitted == ()
    assert pack1.manifest["patch"] == "patch"

    patch_txt = pack1.files["patch"].data.decode("utf-8")
    assert "[id]/page.tsx" in patch_txt
    assert "@scope/pkg/index.ts" in patch_txt
    assert "i/page.tsx" not in patch_txt

    paths = [e["path"] for e in pack1.manifest["entries"]]
    assert "@scope/pkg/index.ts" in paths
    assert "[id]/page.tsx" in paths
    assert "docs/100%25%20notes.txt" in paths

    # Check line counts including unterminated last line
    notes_ent = next(e for e in pack1.manifest["entries"] if e["path"] == "docs/100%25%20notes.txt")
    assert notes_ent["lines_base"] == 2
    assert notes_ent["lines_head"] == 3
    assert count_lines(b"") == 0
    assert count_lines(b"one") == 1
    assert count_lines(b"one\n") == 1
    assert encode_manifest_path(b"a b%c\xff\n") == "a%20b%25c%FF%0A"

    # Every file in pack.files is an opaque Cleared object; materialize creates 0700 dir + 0400 files
    assert all(isinstance(v, Cleared) for v in pack1.files.values())
    mat = tmp_path / "mat_pack"
    materialize_pack(pack1, mat)
    assert stat.S_IMODE(os.stat(mat).st_mode) == 0o700
    assert stat.S_IMODE(os.stat(mat / "MANIFEST.json").st_mode) == 0o400
    assert (mat / "patch").read_bytes() == pack1.files["patch"].data


def test_gitattributes_minus_diff_hides_nothing_and_context_drop_over_25(tmp_path: Path) -> None:
    """`.gitattributes` `*.py -diff` cannot hide modified files from patch OR unchanged callers from context grep."""
    repo = tmp_path / "repo"
    init_files = {
        ".gitattributes": "*.py -diff\n",
        "pkg/core.py": "def unique_target_fn(x):\n    return x + 1\n\ndef common_helper_fn(x):\n    return x\n",
        "pkg/caller.py": "from pkg.core import unique_target_fn\n\ndef run():\n    return unique_target_fn(5)\n",
    }
    # 26 unchanged callers of common_helper_fn -> must drop `common_helper_fn` (> 25 hits)!
    for idx in range(26):
        init_files[f"pkg/many_{idx:02d}.py"] = f"from pkg.core import common_helper_fn\nv = common_helper_fn({idx})\n"

    git_init_and_commit(repo, init_files, "init")
    git_run(repo, "checkout", "-b", "feat/attrs")
    (repo / "pkg/core.py").write_text(
        "def unique_target_fn(x):\n    return x + 2\n\ndef common_helper_fn(x):\n    return x * 2\n",
        encoding="utf-8",
    )
    git_commit_all(repo, "edit under -diff")

    pack = build_evidence_pack(repo, target_ref="main", include_context=True)
    assert pack.omitted == ()
    assert pack.manifest["patch"] == "patch"
    patch_txt = pack.files["patch"].data.decode("utf-8")
    assert "return x + 2" in patch_txt

    ctx_entries = [e for e in pack.manifest["entries"] if e["status"] == "context"]
    assert [e["path"] for e in ctx_entries] == ["pkg/caller.py"]
    assert ctx_entries[0]["required"] is False
    assert ctx_entries[0]["same_blob"] is True
    assert "common_helper_fn" in pack.manifest["context_dropped_symbols"]


def test_deleted_file_secret_refused_and_same_blob_symlink_handling(tmp_path: Path) -> None:
    """Deleted file containing a secret triggers `SecretRefusal`; mode-only change sets `same_blob=True`."""
    repo = tmp_path / "repo"
    synthetic_aws = "AKIA" + "0123456789ABCDEF"
    git_init_and_commit(
        repo,
        {
            "old_creds.py": f'AWS = "{synthetic_aws}"\n',
            "tool.sh": "#!/bin/sh\necho ok\n",
        },
        "init",
    )
    git_run(repo, "checkout", "-b", "feat/del")
    (repo / "old_creds.py").unlink()
    git_commit_all(repo, "delete secret file")

    with pytest.raises(SecretRefusal) as exc_info:
        build_evidence_pack(repo, target_ref="main")
    assert exc_info.value.hits[0].rule == "aws"
    assert synthetic_aws not in str(exc_info.value)

    # Separate clean repo testing `same_blob` (chmod +x) and git symlink (`120000`)
    repo2 = tmp_path / "repo2"
    git_init_and_commit(repo2, {"run.sh": "#!/bin/sh\necho hi\n"}, "init")
    git_run(repo2, "checkout", "-b", "feat/mode-and-sym")
    os.chmod(repo2 / "run.sh", 0o755)
    (repo2 / "link.sh").symlink_to("run.sh")
    git_commit_all(repo2, "chmod and symlink")

    pack2 = build_evidence_pack(repo2, target_ref="main")
    by_path = {e["path"]: e for e in pack2.manifest["entries"]}
    assert by_path["run.sh"]["same_blob"] is True
    assert by_path["run.sh"]["lines_base"] == 2 and by_path["run.sh"]["lines_head"] == 2
    run_num = int(by_path["run.sh"]["id"][1:])
    assert f"b/{run_num:04d}.head" in pack2.files
    assert f"b/{run_num:04d}.base" not in pack2.files
    assert by_path["link.sh"]["kind_head"] == "symlink"
    assert by_path["link.sh"]["required"] is True

    # Shallow clone fails closed with PackGitError
    shallow = tmp_path / "shallow"
    subprocess.run(["git", "clone", "--depth=1", f"file://{repo2}", str(shallow)], check=True, capture_output=True)
    with pytest.raises(PackGitError, match="shallow"):
        build_evidence_pack(shallow, target_ref="HEAD")


def test_manifest_budget_binary_context_quotepath_missing_target_and_oversize_binary_peek(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Manifest accounted in budget, text-filtered & bounded context, quotePath invariant, and 8 KiB oversize peek."""
    from goodfence.cli import main as cli_main

    # 1. Exact 2 MiB text & 2 MiB-200B text exceed budget once MANIFEST.json is counted; 400 bodies -> 400 files max
    repo_2m = tmp_path / "repo_2m"
    git_init_and_commit(repo_2m, {"a.txt": "ok\n"}, "init")
    git_run(repo_2m, "checkout", "-b", "feat/2m")
    (repo_2m / "exact.txt").write_bytes(b"A" * (2 << 20))
    git_commit_all(repo_2m, "exact 2m")
    p_2m = build_evidence_pack(repo_2m, target_ref="main")
    assert len(p_2m.omitted) == 1 and p_2m.omitted[0]["reason"] == "budget-bytes"
    assert sum(len(v.data) for v in p_2m.files.values()) == p_2m.manifest["budget"]["used_bytes"] <= (2 << 20)

    repo_near = tmp_path / "repo_near"
    git_init_and_commit(repo_near, {"a.txt": "ok\n"}, "init")
    git_run(repo_near, "checkout", "-b", "feat/near")
    (repo_near / "near.txt").write_bytes(b"A" * ((2 << 20) - 200))
    git_commit_all(repo_near, "near 2m")
    p_near = build_evidence_pack(repo_near, target_ref="main")
    assert len(p_near.omitted) == 1 and p_near.omitted[0]["reason"] == "budget-bytes"
    assert sum(len(v.data) for v in p_near.files.values()) == p_near.manifest["budget"]["used_bytes"] <= (2 << 20)

    # Negative control: 2 MiB - 2048 fits with MANIFEST.json cleanly (patch skipped, omitted empty)
    repo_fit = tmp_path / "repo_fit"
    git_init_and_commit(repo_fit, {"a.txt": "ok\n"}, "init")
    git_run(repo_fit, "checkout", "-b", "feat/fit")
    (repo_fit / "fit.txt").write_bytes(b"A" * ((2 << 20) - 2048))
    git_commit_all(repo_fit, "fit 2m")
    p_fit = build_evidence_pack(repo_fit, target_ref="main")
    assert p_fit.omitted == ()
    assert sum(len(v.data) for v in p_fit.files.values()) == p_fit.manifest["budget"]["used_bytes"] <= (2 << 20)

    # 400 added bodies with max_files=400 -> 1 omitted (MANIFEST.json reserves 1 slot -> 400 sealed files total)
    repo_400 = tmp_path / "repo_400"
    git_init_and_commit(repo_400, {"init.txt": "0\n"}, "init")
    git_run(repo_400, "checkout", "-b", "feat/400")
    for k in range(400):
        (repo_400 / f"f{k:03d}.txt").write_text("x\n", encoding="utf-8")
    git_commit_all(repo_400, "400 files")
    p_400 = build_evidence_pack(repo_400, target_ref="main")
    assert len(p_400.files) == 400 and p_400.manifest["budget"]["used_files"] == 400
    assert len(p_400.omitted) == 1 and p_400.omitted[0]["reason"] == "budget-files"

    # Negative control: 399 added bodies fit cleanly in 400 total files (399 bodies + MANIFEST.json)
    git_run(repo_400, "checkout", "main")
    git_run(repo_400, "checkout", "-b", "feat/399")
    for k in range(399):
        (repo_400 / f"f{k:03d}.txt").write_text("x\n", encoding="utf-8")
    git_commit_all(repo_400, "399 files")
    p_399 = build_evidence_pack(repo_400, target_ref="main")
    assert p_399.omitted == () and len(p_399.files) == 400 and p_399.manifest["budget"]["used_files"] == 400

    # 2. 25 NUL-bearing binary .py files cannot crowd out 1 genuine text .py caller
    repo_ctx = tmp_path / "repo_ctx"
    ctx_init: dict[str, str] = {
        "pkg/core.py": "def only_real_caller_sym(x):\n    return x + 1\n",
        "pkg/caller.py": "from pkg.core import only_real_caller_sym\nval = only_real_caller_sym(7)\n",
    }
    git_init_and_commit(repo_ctx, ctx_init, "init")
    for k in range(25):
        (repo_ctx / f"pkg/bin_{k:02d}.py").write_bytes(b"\x00only_real_caller_sym\n")
    git_commit_all(repo_ctx, "add 25 binary .py files")
    git_run(repo_ctx, "checkout", "-b", "feat/ctx")
    (repo_ctx / "pkg/core.py").write_text("def only_real_caller_sym(x):\n    return x + 2\n", encoding="utf-8")
    git_commit_all(repo_ctx, "edit core")
    p_ctx = build_evidence_pack(repo_ctx, target_ref="main", include_context=True)
    assert [e["path"] for e in p_ctx.manifest["entries"] if e["status"] == "context"] == ["pkg/caller.py"]
    assert "only_real_caller_sym" not in p_ctx.manifest["context_dropped_symbols"]

    # Context inspection must not retain raw bytes in blob_cache across candidates
    caller_oid = git_run(repo_ctx, "rev-parse", "HEAD:pkg/caller.py").stdout.strip()
    cache_check: dict[str, bytes] = {}
    text_ok_check: dict[str, bool] = {}
    cands_out, was_trunc = pack_mod._filter_text_context_cands(
        repo_ctx, [(b"pkg/caller.py", "100644", caller_oid)], {}, cache_check, text_ok_check, {}, pack_mod.MAX_CONTEXT_BYTES
    )
    assert len(cands_out) == 1 and was_trunc is False
    assert text_ok_check == {caller_oid: True} and cache_check == {}

    # Boundary: 127 binary + 1 text sorting after -> still included (not truncated); 128 binary + 1 text -> dropped (never silent)
    repo_trunc = tmp_path / "repo_trunc"
    git_init_and_commit(
        repo_trunc,
        {
            "pkg/core.py": "def bounded_inspect_sym(x):\n    return x + 1\n",
            "pkg/z_caller.py": "from pkg.core import bounded_inspect_sym\nval = bounded_inspect_sym(1)\n",
        },
        "init",
    )
    for k in range(127):
        (repo_trunc / f"pkg/a_bin_{k:03d}.py").write_bytes(b"\x00bounded_inspect_sym\n")
    git_commit_all(repo_trunc, "add 127 binary")
    git_run(repo_trunc, "checkout", "-b", "feat/trunc127")
    (repo_trunc / "pkg/core.py").write_text("def bounded_inspect_sym(x):\n    return x + 2\n", encoding="utf-8")
    git_commit_all(repo_trunc, "edit core 127")
    p_127 = build_evidence_pack(repo_trunc, target_ref="main", include_context=True)
    assert [e["path"] for e in p_127.manifest["entries"] if e["status"] == "context"] == ["pkg/z_caller.py"]
    assert "bounded_inspect_sym" not in p_127.manifest["context_dropped_symbols"]

    git_run(repo_trunc, "checkout", "main")
    (repo_trunc / "pkg/a_bin_127.py").write_bytes(b"\x00bounded_inspect_sym\n")
    git_commit_all(repo_trunc, "add 128th binary on main")
    git_run(repo_trunc, "checkout", "-b", "feat/trunc128")
    (repo_trunc / "pkg/core.py").write_text("def bounded_inspect_sym(x):\n    return x + 3\n", encoding="utf-8")
    git_commit_all(repo_trunc, "edit core 128")
    p_128 = build_evidence_pack(repo_trunc, target_ref="main", include_context=True)
    assert [e["path"] for e in p_128.manifest["entries"] if e["status"] == "context"] == []
    assert "bounded_inspect_sym" in p_128.manifest["context_dropped_symbols"]

    # 3. pack_sha256 & patch are invariant to core.quotePath
    repo_qp = tmp_path / "repo_qp"
    git_init_and_commit(repo_qp, {"docs/café.py": "x = 1\n"}, "init")
    git_run(repo_qp, "checkout", "-b", "feat/qp")
    (repo_qp / "docs/café.py").write_text("x = 2\n", encoding="utf-8")
    git_commit_all(repo_qp, "edit unicode")
    git_run(repo_qp, "config", "core.quotePath", "true")
    p_qt = build_evidence_pack(repo_qp, target_ref="main")
    git_run(repo_qp, "config", "core.quotePath", "false")
    p_qf = build_evidence_pack(repo_qp, target_ref="main")
    assert p_qt.digest == p_qf.digest and p_qt.files["patch"].data == p_qf.files["patch"].data
    assert b"docs/caf\xc3\xa9.py" in p_qt.files["patch"].data

    # 4. Missing target recommends --target <ref>, never .goodfence/config.toml
    with pytest.raises(PackGitError) as t_exc:
        build_evidence_pack(repo_qp)
    t_msg = str(t_exc.value)
    assert "--target" in t_msg and "config.toml" not in t_msg

    # 5. Oversize binary classified via 8 KiB peek -> non_text[] (exit 0); oversize text & UTF-16 BOM -> omitted[] (exit 3)
    repo_peek = tmp_path / "repo_peek"
    git_init_and_commit(repo_peek, {"a.py": "x = 1\n"}, "init")
    git_run(repo_peek, "checkout", "-b", "feat/png")
    (repo_peek / "big.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + b"\x00" * (3 << 20))
    git_commit_all(repo_peek, "add 3MiB png")
    png_oid = git_run(repo_peek, "rev-parse", "HEAD:big.png").stdout.strip()

    full_read_oids: list[str] = []
    peek_lens: list[int] = []
    real_batch = pack_mod.read_blobs_batch
    real_peek = pack_mod.peek_blob_prefix

    def _spy_batch(r: Path, oids: list[str]):
        full_read_oids.extend(oids)
        return real_batch(r, oids)

    def _spy_peek(r: Path, oid: str, max_bytes: int = 8192):
        data, err = real_peek(r, oid, max_bytes)
        peek_lens.append(len(data))
        return data, err

    monkeypatch.setattr(pack_mod, "read_blobs_batch", _spy_batch)
    monkeypatch.setattr(pack_mod, "peek_blob_prefix", _spy_peek)

    p_png = build_evidence_pack(repo_peek, target_ref="main")
    assert png_oid not in full_read_oids
    assert peek_lens and all(n <= 8192 for n in peek_lens)
    assert p_png.omitted == () and p_png.has_required is False
    assert len(p_png.non_text) == 1 and p_png.non_text[0]["kind_head"] == "binary"
    assert cli_main(["review", "--root", str(repo_peek), "--target", "main", "--dry-run"]) == 0

    git_run(repo_peek, "checkout", "main")
    git_run(repo_peek, "checkout", "-b", "feat/bigtxt")
    (repo_peek / "big.txt").write_bytes(b"line\n" * ((3 << 20) // 5))
    (repo_peek / "utf16.txt").write_bytes(b"\xff\xfe" + b"A\x00" * (3 << 19))
    git_commit_all(repo_peek, "add 3MiB text and utf16")
    txt_oid = git_run(repo_peek, "rev-parse", "HEAD:big.txt").stdout.strip()
    u16_oid = git_run(repo_peek, "rev-parse", "HEAD:utf16.txt").stdout.strip()
    p_txt = build_evidence_pack(repo_peek, target_ref="main")
    assert txt_oid not in full_read_oids and u16_oid not in full_read_oids
    assert all(n <= 8192 for n in peek_lens)
    assert {o["path"] for o in p_txt.omitted} == {"big.txt", "utf16.txt"}
    assert cli_main(["review", "--root", str(repo_peek), "--target", "main", "--dry-run"]) == 3
