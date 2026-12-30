"""Offline importer contracts against real S0 snapshots."""
from dataclasses import FrozenInstanceError
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess

import pytest

from goodfence import compdb
from goodfence.config import GoodfenceConfig
from goodfence.config_values import CppSearch, matches_any_glob
from goodfence.layers import LayerInputReadError, LayerSnapshot
from tests._kit import git_commit_tree_files, git_init_and_commit


def write(path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(rows if isinstance(rows, bytes) else json.dumps(rows).encode())
    return path


def snapshot(tmp_path, *files):
    repo = tmp_path / "repo"
    for name in files:
        write(repo / name, b"")
    return LayerSnapshot(repo, GoodfenceConfig())


@pytest.fixture
def snap(tmp_path):
    return snapshot(tmp_path, "a.cpp", "inc/a.h", "two/b.h", "private/one.h", "sdk/z.h")


def row(file="a.cpp", *args, directory="/remote", driver="clang++"):
    return {"directory": str(directory), "file": file, "arguments": [driver, *args, file]}


def run(snap, rows, **opts):
    db = write(snap.repo.parent / "commands.json", rows)
    return compdb.import_db(snap, dbs=[db], colcon=(), mappings=opts.pop("mappings", ["/remote=."]),
                            scopes=opts.pop("scopes", ()), **opts)


def inputs(snap, *dbs, colcon=()):
    return compdb.import_db(snap, dbs=dbs, colcon=colcon, mappings=("/remote=.",), scopes=())


def check_relation(snap, proposal):
    expanded = [(path, (p.quote_roots, p.include_roots, p.system_roots))
                for p in proposal.profiles for path in snap.all_repo_paths if matches_any_glob(path, p.from_globs)]
    assert tuple(sorted(expanded)) == proposal.tu_chains
    assert [p.id for p in proposal.profiles] == sorted(p.id for p in proposal.profiles)


def test_colcon_variants_chunk_and_revalidate(tmp_path):
    # A different variant in every sibling directory vetoes recursive coalescing.
    files = [f"src/{i:03}/a.cpp" for i in range(257)]
    others = [path.replace("a.cpp", "b.cpp") for path in files]
    snap = snapshot(tmp_path, *files, *others, "inc/a.h")
    root = tmp_path / "colcon"
    a = write(root / "z/compile_commands.json", [row(p, "-Iinc") for p in files] + [row(files[0], "-Iinc")])
    b = write(root / "a/compile_commands.json", [row(p) for p in others] + [row(files[0])])
    write(root / "a/ignored/compile_commands.json", b"invalid")
    write(root / "compile_commands.json", b"also ignored")
    proposal = inputs(snap, colcon=[root])
    assert proposal.status_code == 0 and proposal.manual == proposal.uncovered == ()
    assert not hasattr(proposal, "__dict__")
    with pytest.raises(FrozenInstanceError):
        proposal.profiles = ()
    check_relation(snap, proposal)
    digest = sha256(b'[[],["inc"],[]]').hexdigest()[:20]
    assert [p for p in proposal.profiles if p.include_roots] == [
        CppSearch(f"db-{digest}-001", tuple(files[:256]), ("inc",)),
        CppSearch(f"db-{digest}-002", (files[256],), ("inc",)),
    ]
    assert len(proposal.tu_chains) == 515
    assert dict(proposal.audits)["additional_variants"] == 1
    assert dict(proposal.audits)["duplicates"] == 1
    assert inputs(snap, b, a).profiles == inputs(snap, a, b).profiles == proposal.profiles
    assert inputs(snap, a, colcon=[root]).status_code == 2
    assert proposal.verify_inputs() is None
    write(a, json.loads(a.read_bytes())[::-1])
    with pytest.raises(ValueError):
        proposal.verify_inputs()
    revised = inputs(snap, colcon=[root])
    assert revised == proposal and revised.inputs != proposal.inputs
    (root / "new-package").mkdir()
    with pytest.raises(ValueError):
        revised.verify_inputs()


def test_cmake_out_of_tree_and_map_prefix(snap, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    db = Path("cmake/out/compile_commands.json")
    write(db, [row("../repo/a.cpp", "-I../repo/inc", "-isystem/sdk", "-o", "a.o", directory="..")])
    from_disk = compdb.import_db(snap, dbs=[str(db)], colcon=[], mappings=[], scopes=[])
    assert from_disk.status_code == 0
    mapped = run(snap, [row("/remote/./a.cpp", "-I/builder/inc")], mappings=["/remote=.", "/builder/inc=inc"])
    assert mapped.status_code == 0 and mapped.profiles == from_disk.profiles
    assert mapped.tu_chains == (("a.cpp", ((), ("inc",), ())),)
    assert run(snap, [row("/remoteX/a.cpp", "-I/remote/inc")]).status_code == 1
    for bad in ["/remote/child=inc", "/remote=two", "/remote=.", "/host=..", "/a/../b=.",
                f"{snap.repo}/inc=.", "/host=a//b", "/x=.git", "host=.", "/host=i*"]:
        assert run(snap, [row()], mappings=["/remote=.", bad]).status_code == 2


def test_ignored_and_blocked_roots(tmp_path):
    repo = tmp_path / "repo"
    git_init_and_commit(repo, {"a.cpp": "", ".gitignore": "/build/\n", "vendor/lib.h": "", "src/h.h": ""})
    write(repo / "build/a.h", b"")
    (repo / "linked").symlink_to("src")
    snap = LayerSnapshot(repo, GoodfenceConfig())
    for root in ("build", "linked", "linked/../src", "missing", "/remote/../remote/src", "/remote/not-there"):
        result = run(snap, [row("a.cpp", "-isystem" + root)])
        assert result.status_code == 1 and result.tu_chains == ()
    assert run(snap, [row("a.cpp", "-Ivendor", "-I.")]).status_code == 0
    (repo / "src/h.h").unlink()
    assert run(snap, [row("a.cpp", "-Isrc")]).status_code == 2
    assert run(LayerSnapshot(repo, GoodfenceConfig()), [row("a.cpp", "-Isrc")]).status_code == 1


def test_aliases_and_literal_tus(tmp_path):
    aliases_repo = tmp_path / "aliases" / "repo"
    git_commit_tree_files(aliases_repo, {"a.cpp": "", "Case/z.h": "", "case/y.h": ""})
    with pytest.raises(LayerInputReadError, match="Git path collision"):
        LayerSnapshot(aliases_repo, GoodfenceConfig())
    snap = snapshot(tmp_path, "a.cpp", "s*/test.cpp", "q?.C", "x[0].cc", "x.hpp")
    for arg in ("-ICase", "-Icase", "-I//server", "-IC:/path", "-I../../../../", "-I/remote/.git"):
        assert run(snap, [row("a.cpp", arg)]).tu_chains == ()
    for file in ("s*/test.cpp", "q?.C", "x[0].cc", "x.hpp", "missing.c", "/outside.cpp"):
        result = run(snap, [row(file)])
        assert result.status_code == 1 and not result.tu_chains


def test_coalescing_and_scope(tmp_path):
    files = ["src/a.cpp", "src/b.cpp", "src/deep/d.cpp", "src/deep/e.cpp", "a.C", "b.C", "src/t.cc", "z.cc"]
    snap = snapshot(tmp_path, *files, "src/test.h", "src/deep/k.hpp", "vendor/excluded.cpp")
    rows = [row(p, "-Isrc" if "/deep/" in p else "-I.") for p in files]
    result = run(snap, rows)
    assert result.status_code == 0
    check_relation(snap, result)
    assert {p.include_roots: p.from_globs for p in result.profiles} == {
        (".",): ("**/*.C", "**/*.cc", "src/*.cpp"), ("src",): ("src/deep/**/*.cpp",)}
    scoped = run(snap, [*rows, row("z.cc", "-unknown")], scopes=["src/a.cpp", "src/b.cpp"])
    assert scoped.status_code == 0 and scoped.profiles[0].from_globs == ("src/*.cpp",)
    assert dict(scoped.audits)["outside-scope"] == 7
    check_relation(snap, scoped)
    missing = run(snap, rows[:-1])
    assert missing.status_code == 1 and missing.uncovered == ("z.cc",)
    check_relation(snap, missing)
    assert run(snap, rows + [row("absent.cpp")], scopes=["src/**"]).status_code == 1
    assert run(snap, rows, scopes=["other/**"]).status_code == 1
    assert run(snap, rows, scopes=["src/**"], unreal=True).status_code == 2
    assert run(snap, rows, scopes=["src/***"]).status_code == 2
    assert run(snap, rows + [dict(row("z.cc"), output=3)], scopes=["src/**"]).status_code == 2
    oversized = row("z.cc", "-I/" + "x" * 4096)
    assert run(snap, [*rows, oversized], scopes=["src/**"]).status_code == 2


def test_option_grammar_and_privacy(snap):
    args = ["-iquote", "private", "-Itwo", "-I", "inc", "-I./two", "-isystem/remote/sdk",
            "-isystem/external/secret", "--sysroot=/external/SDK", "-o", "/tmp/here.o", "-MFdeps",
            "-MT", "goal", "-MQgoal", "-U", "_ABC", "-DSECRET=hidden", "-D", "_EMPTY=",
            "-arch", "arm64", "-mmacosx-version-min=10.14.1", "-x", "c++", "-std=gnu++2b"]
    args += ("-c -S -E -pipe -pthread -fPIC -fpic -fPIE -fpie -fexceptions -fno-exceptions -frtti -fno-rtti "
             "-ffunction-sections -fdata-sections -MD -MMD -MP -w -Wall -Wextra -Werror -Wpedantic "
             "-pedantic -g -g0 -g1 -g2 -g3 -ggdb -O0 -O1 -O2 -O3 -Os -Oz -Og -Ofast").split()
    result = run(snap, [row("a.cpp", *args, driver="/tool/clang++-19.1.0")])
    assert result.status_code == 0
    assert result.tu_chains == (("a.cpp", (("private",), ("two", "inc"), ("sdk",))),)
    audits = dict(result.audits)
    assert audits["definition"] == 3 and audits["repeated-root"] == 1
    assert audits["host-system"] == audits["host-sdk"] == audits["arch"] == audits["macos-min"] == 1
    assert ("host-system", sha256(b"/external/secret").hexdigest()[:20]) in result.examples
    assert all(part not in repr(result) for part in ("hidden", "SECRET", "/external", "clang", "tool/"))
    for sdk in [("-isysroot", "/Developer/SDK"), ("-isysroot/SDK",), ("--sysroot", "/SDK")]:
        assert run(snap, [row("a.cpp", *sdk)]).status_code == 0


def test_all_unsupported_families_and_swallowed_operands(snap):
    flags = [
        "-working-directory other", "-working-directory=.", "-I-", "-I=inc", "-isystem=inc", "-idirafter inc",
        "-iprefix inc", "-iwithprefix inc", "-Finc", "-iframework inc", "-ivfsoverlay foo", "-fmodule-map-file=x",
        "-nostdinc", "--config=x", "-specs=x", "-Wp,-Iinc", "-Xclang -Wall", "-Xpreprocessor -Wall",
        "-fplugin=module", "-include foo", "-include-pch foo", "-imacros foo", "@file", "/I", "/Iinc",
        "/external:Iinc", "-includefoo", "-I inc -iquote inc", "-I -c", "-I /remote/inc", "-I@file",
        "-I=.", "-I-", "-I-D", "-isystem /remote/sdk", "-iquote /remote/private", "-isystem/sdk -isystemsdk",
        "-I/elsewhere", "-iquote/elsewhere", "-isysroot inc", "-isysroot/remote/inc", "--sysroot=inc",
        "--sysroot /sdk --sysroot /sdk", "-isysroot=/sdk", "-oobj", "-MF-obj", "-o -c", "-MT @file",
        "-MQ=bad", "-D9", "-UFOO=1", "-DCOUNT()", "-D -c", "-arch mips", "-std=c17",
        "-std=gnu++29", "-std=c++20-extra", "-x c", "-mmacosx-version-min=1.2.3.4", "-Werror=all",
        "-O4", "--", "-", "extra.cpp", "a.cpp", "-I", "-D", "-MT", "-MF", "-o", "-U", "-isystem",
    ]
    bad = [row("a.cpp", *flag.split()) for flag in flags]
    bad += [row(driver=driver) for driver in ("env", "ccache", "sccache", "distcc", "cl", "clang-cl", "clang-1x",
                                             "gcc-١", "gcc-", "CC", "wrapper", "CC=/bin/cc")]
    bad += [dict(row(), arguments=["cc", "-I"]), dict(row(), arguments=["cc", "other.cpp"]),
            dict(row(), arguments=["cc", "-o", "a.cpp"]), row("a.cpp", "-I", ""), dict(row(), other=12)]
    result = run(snap, [row(), *bad])
    assert result.status_code == 1 and sum(dict(result.manual).values()) == len(bad)
    assert result.tu_chains == (("a.cpp", ((), (), ())),)
    assert run(snap, [row(driver=d) for d in ["cc", "c++", "gcc", "g++", "clang", "clang++"]]).status_code == 0


def test_command_and_literal_argv(snap):
    def cmd(text):
        return {"directory": "/remote", "file": "a.cpp", "command": text}
    good = [cmd("""  cl'ang++' -DSTR="a;b" -D'A=foo bar' -o "foo bar" a'.cpp'  """),
            row("a.cpp", "-DVALUE=a;b * 'c'"), cmd("cc '-DX=*?[]{}<>!' a.cpp")]
    assert run(snap, good).status_code == 0
    bad = [cmd(f"cc -DA={c} a.cpp") for c in ";|&<>()*?[]{}!#~"]
    bad += [cmd(f'cc -DSTR="{x}" a.cpp') for x in ("$(pwd)", "$HOME", chr(96), "\\", 'unbalanced"')]
    bad += [cmd("cc -o '' a.cpp"), cmd("A=1 clang a.cpp"), cmd("cc 'a.cpp"), cmd("  ")]
    bad += [row("a.cpp", "-DX=" + a) for a in (r"C:\win", "$pwd", chr(96))]
    assert sum(dict(run(snap, [*bad, row()]).manual).values()) == len(bad)


def test_dialects(tmp_path):
    snap = snapshot(tmp_path, "a.c", "b.C", "c.CXXM", "d.c++", "e.ixx")
    good = [row("a.c", "-x", "c", "-std=gnu2x"), row("b.C", "-std=c++03", "-x", "c++"),
            row("c.CXXM", "-std=gnu++2c"), row("d.c++"), row("e.ixx")]
    assert run(snap, good).status_code == 0
    assert run(snap, [*good, row("a.c", "-x", "c++")]).status_code == 1
    assert run(snap, [*good, row("b.C", "-std=c17")]).status_code == 1


def test_ubt_separated_omissions(tmp_path):
    snap = snapshot(tmp_path, "a.cpp", "App.uproject", "Plugins/Tools/P/P.uplugin",
                    "Source/M/M.Build.cs", "Plugins/Tools/P/Source/N/N.Build.cs", "vendor/Definitions.Owned.h")
    args = ["-include", "/External/Definitions.Engine.h",
            "-include", "Intermediate/Build/Host/Definitions.M.h",
            "-include", "/remote/Plugins/Tools/P/Intermediate/Build/SharedPCH.N.generated.h",
            "-include", "/External/SharedPCH.Tools-2.h"]
    good = row("a.cpp", *args)
    result = run(snap, [good], unreal=True)
    assert result.status_code == 0 and dict(result.audits)["forced-header"] == 4
    assert result.tu_chains == (("a.cpp", ((), (), ())),)
    assert run(snap, [good]).status_code == 1
    bad = [row("a.cpp", *args, *args[:2]), row("a.cpp", "-include-pch", args[1]),
           row("a.cpp", "-include" + args[1]), row("a.cpp", "@clang.rsp")]
    bad += [row("a.cpp", "-include", path) for path in (
        "Definitions.M.h", "Intermediate/Definitions.M.h", "Source/M/Intermediate/Build/Definitions.M.h",
        "/host/../Definitions.M.h", "/host/Definitions.Owned.h", "/host/Definitions..h", "/host/Definitions.Q.hpp",
        "/host/Other.M.h", "/host/SharedPCH.123+.h", "/host/definitions.Q.h", "../External/SharedPCH.M.h",
        "Intermediate/Build/../Build/Definitions.M.h", "/remote/vendor/Definitions.Owned.h", "@header.rsp")]
    result = run(snap, [row(), *bad], unreal=True)
    assert result.status_code == 1 and sum(dict(result.manual).values()) == len(bad)
    (snap.repo / "Intermediate").symlink_to("Source")
    blocked = LayerSnapshot(snap.repo, GoodfenceConfig())
    assert run(blocked, [good], unreal=True).status_code == 1


def test_no_command_derived_io_or_execution(snap, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("unexpected execution or host filesystem lookup")

    def check_access(func):
        def guarded(name, *args, **kwargs):
            if "private-host" in str(name):
                forbidden()
            return func(name, *args, **kwargs)
        return guarded

    # Exclude the authorized snapshot Git relisting from this tripwire.
    monkeypatch.setattr(snap, "verify", lambda: None)
    monkeypatch.setattr(os, "stat", check_access(os.stat))
    monkeypatch.setattr(os, "open", check_access(os.open))
    monkeypatch.setattr(os, "system", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(os.path, "isdir", forbidden)
    db = snap.repo.parent / "pinned.json"
    rows = [row("/remote/a.cpp", "-isystem/private-host/headers", "--sysroot=/private-host/SDK",
                "-o", "/private-host/out", driver="/private-host/g++", directory="/private-host/build"),
            row("a.cpp", "@/private-host/args")]
    db.write_text(json.dumps(rows))
    result = inputs(snap, db)
    assert result.status_code == 1 and len(result.tu_chains) == 1


@pytest.mark.parametrize("kind", ["duplicate", "symlink", "directory-link", "hardlink", "fifo", "directory",
                                  "missing", "package-link", "db-link", "bad-name", "duplicate-listing"])
def test_refuse_unsafe_inputs(snap, tmp_path, kind):
    root = tmp_path / "colcon"
    db = write(root / "package/compile_commands.json", [row()])
    alias = tmp_path / "alias"
    if kind == "duplicate":
        result = inputs(snap, db, db)
    elif kind == "duplicate-listing":
        result = inputs(snap, colcon=[root, root])
    elif kind in ("package-link", "db-link", "bad-name"):
        if kind == "package-link":
            (root / "link").symlink_to(db.parent)
        elif kind == "db-link":
            db.rename(alias)
            db.symlink_to(alias)
        else:
            (root / "bad\nname").mkdir()
        result = inputs(snap, colcon=[root])
    else:
        if kind == "symlink":
            alias.symlink_to(db)
        if kind == "directory-link":
            alias.symlink_to(root)
            alias = alias / "package" / db.name
        if kind == "hardlink":
            alias.hardlink_to(db)
        if kind == "fifo":
            os.mkfifo(alias)
        if kind == "directory":
            alias.mkdir()
        result = inputs(snap, alias)
    assert result.status_code == 2 and not result.profiles
    with pytest.raises(ValueError):
        result.verify_inputs()


def test_listing_changes_and_empty_discovery(snap, tmp_path):
    root = tmp_path / "colcon"
    write(root / "pkg/subdir/compile_commands.json", [row()])
    result = inputs(snap, colcon=[root])
    assert result.status_code == 1 and dict(result.manual)["empty-discovery"] == 1
    db = write(root / "pkg/compile_commands.json", [row()])
    with pytest.raises(ValueError):
        result.verify_inputs()
    result = inputs(snap, colcon=[root])
    assert result.status_code == 0
    replacement = write(tmp_path / "new.json", [row()])
    replacement.replace(db)
    with pytest.raises(ValueError, match="inputs changed"):
        result.verify_inputs()


def test_parent_binding_and_hash_pinned(snap, tmp_path, monkeypatch):
    db = write(tmp_path / "parent/pkg/db", [row()])
    result = inputs(snap, db)
    old = tmp_path / "old"
    db.parent.parent.rename(old)
    db.parent.parent.mkdir()
    (old / "pkg").rename(db.parent)
    with pytest.raises(ValueError):
        result.verify_inputs()
    result = inputs(snap, db)
    # Simulate a filesystem with stale metadata to isolate the hash check.
    stamp = compdb._stamp(db.stat())
    monkeypatch.setattr(compdb, "_stamp", lambda st: stamp)
    write(db, [row("b.cpp")])
    with pytest.raises(ValueError):
        result.verify_inputs()


def test_replacement_during_read_and_before_return(snap, tmp_path, monkeypatch):
    db = write(tmp_path / "db", [row()])
    replacement = write(tmp_path / "other", [row()])
    real_open = os.open

    def race(path, flags, *args, **kwargs):
        fd = real_open(path, flags, *args, **kwargs)
        if path == db.name:
            assert flags & os.O_NOFOLLOW and flags & os.O_NONBLOCK
            replacement.replace(db)
        return fd

    monkeypatch.setattr(os, "open", race)
    assert inputs(snap, db).status_code == 2
    monkeypatch.setattr(os, "open", real_open)
    monkeypatch.setattr(snap, "verify", lambda: write(db, [row("b.cpp")]))
    result = inputs(snap, db)
    assert result.status_code == 2 and not result.profiles


def test_preflight_rejects_before_any_row_decode(snap, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("decoded before lexical validation")

    monkeypatch.setattr(compdb._DECODER, "raw_decode", forbidden)
    first = json.dumps(row()).encode()
    invalid = [b"[" + b"[]," * 2_000_000 + b"[]]", b"\xef\xbb\xbf[]", b"{}", b"[] []", b"[1]", b"[\v]",
               b"[,{}]", b"[{},]", b"[" + first + b" {}]", b"[" + first + b"] x"]
    for suffix in [b'{"x":' + b'[' * 31 + b']' * 31 + b'}', b'{"x":{]', b'{"x":"a\\q"}', b'{"x":"\\u123g"}',
                   b'{"x":01}', b'{"x":true false}', b'{"x":[0,]}', b'{"x":0,}', b'{"x":"\xff"}', b'{"x":"\x00"}',
                   b'{"x":"unclosed}', b'{"x":"' + b"a" * (256 << 10) + b'"}', b"[]", b"null", b"false"]:
        invalid.append(b"[" + first + b"," + suffix + b"]")
    invalid.append(b"[" + b"{}," * 100000 + b"{}]")
    for data in invalid:
        assert run(snap, data).status_code == 2


def test_exact_row_slices_escape_parity_and_limits(snap, monkeypatch):
    original = compdb._DECODER.raw_decode
    decoded = []

    def record(text):
        decoded.append(text)
        return original(text)

    monkeypatch.setattr(compdb._DECODER, "raw_decode", record)
    first = json.dumps(dict(row(), output='[]{}"\\,\\\\"尾'), ensure_ascii=False)
    second = json.dumps(row())
    second = second[:-1] + " " * ((256 << 10) - len(second)) + "}"
    assert run(snap, f" \n[ \t{first},\n {second}] \r".encode()).status_code == 0
    assert decoded == [first, second]
    assert run(snap, ("[" + second[:-1] + " }]").encode()).status_code == 2
    unknown = json.dumps(row())[:-1] + ',"x":' + '[' * 30 + ']' * 30 + '}'
    assert run(snap, ("[" + unknown + "]").encode()).status_code == 1


def test_decoder_and_schema_errors_suppress_partial_results(snap):
    good = json.dumps(row())
    for extra in ['"file":"a.cpp"', '"f\\u0069le":"a.cpp"', '"meta":{"k":1,"k":2}', '"x":NaN', '"x":Infinity',
                  '"x":-Infinity', '"x":1e999', '"x":"\\ud800"', '"x":"\\udc00"', '"x":"\\u200b"',
                  '"x":["\\u007f"]', '"\\u0001":0', '"x":"\\n"']:
        document = "[" + good + "," + good[:-1] + "," + extra + "}]"
        result = run(snap, document.encode())
        assert result.status_code == 2 and result.profiles == result.tu_chains == ()
    for bad in [dict(row(), command="cc a.cpp"), dict(row(), arguments=[]), dict(row(), arguments=[""]),
                dict(row(), arguments=[1]), dict(row(), arguments="cc a.cpp"), dict(row(), directory=False),
                dict(row(), file=""), dict(row(), output=123), {}, {"directory": ".", "file": "a.cpp", "command": ""}]:
        assert run(snap, [row(), bad]).status_code == 2


@pytest.mark.parametrize("error", [MemoryError, RecursionError, OSError])
def test_decoder_failure_is_atomic(snap, monkeypatch, error):
    def fail(text):
        raise error("raw hostile diagnostic")
    monkeypatch.setattr(compdb._DECODER, "raw_decode", fail)
    result = run(snap, [row()])
    assert result.status_code == 2 and "hostile" not in repr(result)


def test_argv_and_command_boundaries(snap):
    args = ["cc", "a.cpp"] + ["-w"] * 4094
    exact = dict(row(), arguments=args)
    assert run(snap, [exact]).status_code == 0
    assert run(snap, [dict(exact, arguments=args + ["-w"])]).status_code == 2
    command = {"directory": "/remote", "file": "a.cpp", "command": " ".join(args + ["-w"])}
    assert run(snap, [command]).status_code == 2
    prefix = "cc a.cpp -DVALUE="
    value = "é" * ((65536 - len(prefix)) // 2)
    exact = (prefix + value).ljust(65536 - len(value))
    assert len(exact.encode()) == 65536
    assert run(snap, [dict(command, command=exact)]).status_code == 0
    assert run(snap, [dict(command, command=exact + " ")]).status_code == 2
    args = exact[:-1].split()
    assert sum(len(a.encode()) + 1 for a in args) == 65536
    assert run(snap, [dict(row(), arguments=args)]).status_code == 0
    args[-1] += "x"
    assert run(snap, [dict(row(), arguments=args)]).status_code == 2
    assert run(snap, [row("a.cpp", "-isystem/" + "s" * 4095)]).status_code == 0
    assert run(snap, [row("a.cpp", "-isystem/" + "s" * 4096)]).status_code == 2
    assert run(snap, [dict(row(), file="é" * 2049)]).status_code == 2
    assert run(snap, [dict(row(), directory="a" * 4097)]).status_code == 2


def test_chain_and_profile_overflow_still_check_later_errors(tmp_path):
    roots = [f"d{i}" for i in range(257)]
    files = [f"src/{i}.cpp" for i in range(257)]
    snap = snapshot(tmp_path, *(p + "/h.h" for p in roots), *files)
    rows = [row(files[0], "-I" + root) for root in roots]
    one_scope = [files[0]]
    assert run(snap, rows[:256], scopes=one_scope).status_code == 0
    overflow = run(snap, rows, scopes=one_scope)
    assert overflow.status_code == 1 and dict(overflow.manual)["chain-limit"] and not overflow.profiles
    assert run(snap, [*rows, dict(row(), arguments=[])], scopes=one_scope).status_code == 2
    all_roots = [row(files[0], *["-I" + root for root in roots])]
    assert dict(run(snap, all_roots, scopes=one_scope).manual)["root-limit"] == 1
    # The omitted sibling prevents a recursive selector. Two tables for
    # the default variant plus 255 distinct chains exceed the policy cap.
    write(snap.repo / "src/sibling.cpp", b"")
    snap = LayerSnapshot(snap.repo, GoodfenceConfig())
    result = run(snap, [*rows[:255], *map(row, files)])
    assert result.status_code == 1 and dict(result.manual)["profile-limit"] and not result.profiles


def test_aggregate_limits_and_no_source(snap, tmp_path):
    assert inputs(snap).status_code == 2
    assert run(snap, [row()], scopes=["a.cpp"] * 257).status_code == 2
    assert run(snap, [row()], mappings=[f"/opt/{i}=inc" for i in range(257)]).status_code == 2
    a = tmp_path / "a.json"
    assert inputs(snap, *([a] * 257)).status_code == 2
    b = write(tmp_path / "z.json", [row()])
    size = (32 << 20) - b.stat().st_size
    with a.open("wb") as stream:
        stream.write(b"[]")
        for _ in range(size // 65536):
            stream.write(b" " * 65536)
        stream.write(b" " * (size % 65536 - 2))
    assert inputs(snap, a, b).status_code == 0
    with a.open("ab") as stream:
        stream.write(b" ")
    assert inputs(snap, a, b).status_code == 2


def test_aggregate_rows(snap, tmp_path):
    first = write(tmp_path / "a.json", [row()])
    data = json.dumps(row()).encode()
    second = write(tmp_path / "b.json", b"[" + (data + b",") * 99999 + data + b"]")
    result = inputs(snap, second)
    assert result.status_code == 0 and dict(result.audits)["duplicates"] == 99999
    assert len(result.tu_chains) == 1
    assert inputs(snap, first, second).status_code == 2


def test_deterministic_bounded_host_digests(snap):
    rows = [row("a.cpp", "-isystem/sdk/" + str(i)) for i in range(48)]
    a, b = run(snap, rows), run(snap, rows[::-1])
    assert a.status_code == b.status_code == 0
    assert a.examples == b.examples and len(a.examples) == 16
    assert a.audits == b.audits and dict(a.audits)["host-system"] == 48
    assert dict(b.audits)["duplicates"] == 47


def test_digest_collision_is_incomplete(snap, monkeypatch):
    real = compdb.sha256

    def collision(data=b""):
        return real(b"constant" if data.startswith(b"[[") else data)

    monkeypatch.setattr(compdb, "sha256", collision)
    result = run(snap, [row("a.cpp", "-Iinc"), row()])
    assert result.status_code == 1 and not result.profiles and dict(result.manual)["digest-collision"]


def test_pool_interning_and_budget(snap):
    state = compdb._Import(snap, ["/remote=."], (), False)
    state.budget = len("a.cppinc")
    for _ in range(4):
        state.reduce("/", row("a.cpp", "-Iinc"))
    assert state.budget == 0 and len(state.groups) == 1
    with pytest.raises(ValueError):
        state.reduce("/", row("a.cpp", "-Itwo"))


def test_colcon_entry_and_database_limits(snap, tmp_path):
    root = tmp_path / "packages"
    for i in range(256):
        write(root / str(i) / "compile_commands.json", [row()])
    proposal = inputs(snap, colcon=[root])
    assert proposal.status_code == 0
    assert dict(proposal.audits)["databases"] == 256
    with pytest.raises(ValueError):
        compdb._read(root, True, 255)
    write(root / "overflow/compile_commands.json", [row()])
    assert inputs(snap, colcon=[root]).status_code == 2


def test_short_read(snap, tmp_path, monkeypatch):
    from contextlib import contextmanager
    from types import SimpleNamespace

    db = write(tmp_path / "db", [row()])
    fdopen = os.fdopen

    @contextmanager
    def truncated(fd, mode):
        with fdopen(fd, mode) as stream:
            yield SimpleNamespace(read=lambda size: stream.read(size)[:-1])

    monkeypatch.setattr(os, "fdopen", truncated)
    assert inputs(snap, db).status_code == 2


def test_retained_selector_and_uncovered_payload(tmp_path):
    snap = snapshot(tmp_path, "a.cpp", "b.cpp", "c.c")
    state = compdb._Import(snap, ["/remote=."], (), False)
    state.budget = len("a.cppb.cppc.c**/*.cpp") - 1
    state.reduce("/", row("a.cpp"))
    state.reduce("/", row("b.cpp"))
    with pytest.raises(ValueError):
        state.finish(())
