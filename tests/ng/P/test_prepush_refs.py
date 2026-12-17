"""Byte-level protocol, independent runtime limits and CLI refusal points."""

import io
import time

import pytest

from goodfence.agent import prepush
from goodfence.agent.prepush_refs import MAX_BYTES, Refusal, RefUpdate, allowed_orphans, parse
from goodfence.cli import main


@pytest.mark.parametrize("width", [40, 64])
def test_protocol(width):
    a, b, zero = (c * width for c in (b"a", b"b", b"0"))
    tag = b"refs/tags/v1"
    line = b"HEAD " + a + b" " + tag + b" " + zero + b"\n"
    assert parse(b"", width) == []
    assert parse(line, width) == [RefUpdate(tag, a.decode(), None)]
    for src in (b"refs/heads/x", a, b"HEAD@{1 day ago}", b"refs/heads/\xff", b'refs/heads/a"$(x)'):
        update = line.replace(b"HEAD", src).replace(zero, b).replace(b"\n", b"\r\n")
        assert parse(update, width) == [RefUpdate(tag, a.decode(), b.decode())]
    for ref in (b"refs/notes/c", b"refs/heads/\xff", b"refs/for/main"):
        assert parse(line.replace(tag, ref), width)[0].remote == ref
    deletion = b"(delete) " + zero + b" refs/heads/x " + zero + b"\n"
    assert parse(deletion, width) == [RefUpdate(b"refs/heads/x", None, None)]
    update = deletion.replace(zero + b"\n", a + b"\n")
    assert parse(update + line, width) == [RefUpdate(b"refs/heads/x", None, a.decode()), *parse(line, width)]
    assert not parse(line.replace(zero, a), width)
    for bad in (line[:-1], b"\n", b"HEAD x y\n", line.replace(a, b"aaaa"), line.replace(a, a.upper()),
                line.replace(a, zero), line.replace(b"HEAD", b"(delete)"), line + line,
                line.replace(b"HEAD", b"\x7f"), b"\x00" + line, b"x" * 8192 + line,
                line.replace(b"\n", b"\r\r\n"), line.replace(b"HEAD", b"")):
        with pytest.raises(Refusal):
            parse(bad, width)
    for name in (b"main", b"refs/", b"refs/heads/..", b"refs/a.lock", b"refs/a*", b"refs//a"):
        with pytest.raises(Refusal):
            parse(line.replace(tag, name), width)
    with pytest.raises(Refusal):
        parse(line, 104 - width)


def test_bounds():
    with pytest.raises(Refusal):
        parse(b"x" * (MAX_BYTES + 1), 40)
    line = b"HEAD " + b"a" * 40 + b" refs/heads/%d " + b"0" * 40 + b"\n"
    data = b"".join(line % i for i in range(65_536))
    for count in (1_025, 5_000, 65_535, 65_536):
        assert len(parse(b"".join(line % i for i in range(count)), 40)) == count
    assert len(parse(data + line.replace(b"heads", b"notes") % 0, 40)) == 65_537
    for name in (b"heads", b"tags"):
        with pytest.raises(Refusal, match="too many"):
            parse(data + line.replace(b"heads", name) % 65_536, 40)


def test_ref_law_and_deadline(capsys, monkeypatch):
    for value in (["*"], ["refs/heads/release*"], ["refs/heads/[ab]"], "refs/heads/main", [4]):
        with pytest.raises(Refusal):
            allowed_orphans({"hooks": {"allow_orphan_refs": value}})
    assert prepush.run_hook_pre_push(data=b"", timeout=0) == 2
    assert "deadline exceeded" in capsys.readouterr().err
    monkeypatch.setattr(prepush, "_push", lambda *a: time.sleep(0.02) or 0)
    assert prepush.run_hook_pre_push(data=b"test", timeout=0.001) == 2
    assert "deadline exceeded" in capsys.readouterr().err


def test_cli_remote_arguments_are_opaque(capsys, monkeypatch):
    secret = "https://a:secret@invalid.example"
    monkeypatch.setattr(prepush.sys, "stdin", io.StringIO())
    monkeypatch.setattr(prepush, "_read_updates", lambda _: b"")
    for name in ("--root", "--repo", "--head", "--help"):
        assert main(["hook", "pre-push", name, secret]) == 0
    assert main(["hook", "pre-push", "--repo", "x", secret]) == 2
    output = capsys.readouterr()
    assert "secret" not in output.out + output.err


@pytest.mark.parametrize("command", ["lease-check", "check"])
def test_cli_exception_boundary(monkeypatch, capsys, command):
    from goodfence import cli_full, lease_git

    module, fn = (lease_git, "run_lease_check") if command == "lease-check" else (cli_full, "run_full_cli")
    def dispatch(*args, **kwargs):
        if failure:
            raise failure
        return 1

    monkeypatch.setattr(module, fn, dispatch)
    failure = None
    assert main([command]) == 1
    failure = RuntimeError("private text")
    assert main([command]) == 2
    assert capsys.readouterr().err == "ERROR: internal error (RuntimeError)\n"
    for failure in (KeyboardInterrupt(), SystemExit(7)):
        with pytest.raises(type(failure)):
            main([command])


def test_load_toml_i64_and_depth_guard():
    import tomllib
    from goodfence.agent.prepush_refs import load_toml

    assert load_toml(f"a = {(1 << 63) - 1}\nb = {-(1 << 63)}\n") == {
        "a": (1 << 63) - 1, "b": -(1 << 63),
    }
    for bad in (
        "fail_lines = 99999999999999999999\n",
        f"x = {1 << 63}\n",
        f"x = {-(1 << 63) - 1}\n",
        "x = " + "[" * 5000 + "]" * 5000 + "\n",
    ):
        with pytest.raises(tomllib.TOMLDecodeError):
            load_toml(bad)


def test_canonical_remote_url_identity_and_forks(tmp_path):
    from goodfence.agent.prepush_refs import same_remote_url

    repo = tmp_path / "repo"
    repo.mkdir()
    bare = tmp_path / "origin.git"
    bare.mkdir()
    fork = tmp_path / "fork.git"
    fork.mkdir()
    link = tmp_path / "link.git"
    link.symlink_to(bare)

    # Network URLs: GitHub SSH / HTTPS / ssh.github.com:443 / percent-encoded / casefolded
    gh = "https://github.com/Org/Repo.git"
    for same in (
        "git@github.com:org/repo",
        "https://user:pass@GitHub.COM:443/org/repo/",
        "ssh://git@ssh.github.com:443/org//repo/.git",
        "https://github.com/org/%72epo.git/.",
    ):
        assert same_remote_url(gh, same, repo), same
    assert not same_remote_url(gh, "https://github.com/fork/repo.git", repo)
    assert not same_remote_url(gh, "https://github.com:8443/org/repo.git", repo)

    # Local paths: file://, trailing /, //, /., relative, symlink vs fork
    for same in (
        f"{bare}/", f"{bare}/.", f"file://{bare}", f"file://localhost{bare}/",
        "../origin.git", str(link), str(tmp_path / "origin"),
    ):
        assert same_remote_url(str(bare), same, repo), same
    assert not same_remote_url(str(bare), str(fork), repo)


def test_audit_records_strips_utf8_bom_and_help1_non_tty(monkeypatch):
    from goodfence.agent.prepush_refs import audit_records

    out = b"\xef\xbb\xbfpkg/a.py\0filter\0unspecified\0pkg/a.py\0working-tree-encoding\0unspecified\0"
    audit_records([b"pkg/a.py"], out)
    bad = b"\xef\xbb\xbfpkg/a.py\0filter\0x\0pkg/a.py\0working-tree-encoding\0unspecified\0"
    with pytest.raises(ValueError, match="filter"):
        audit_records([b"pkg/a.py"], bad)

    monkeypatch.setattr("sys.stdin", io.StringIO("junk\n"))
    assert main(["hook", "pre-push", "-h"]) == 2
