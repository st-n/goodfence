"""Bounded offline compilation database import. Only option paths authorize I/O."""
from __future__ import annotations

import json
import math
import os
import posixpath as posix
import re
import stat
from bisect import bisect_left
from collections import Counter, defaultdict
from contextlib import contextmanager
from dataclasses import dataclass, field
from hashlib import sha256
from itertools import chain
from pathlib import Path
from unicodedata import normalize

from goodfence import source_io
from goodfence.config_values import CppSearch, _match_glob_pattern, matches_any_glob
from goodfence.layer_config import _has_control, _is_selector, compact_json, is_layer_path

_TU = frozenset(".c .cc .cpp .cxx .c++ .cppm .ixx .ccm .cxxm .mpp .mxx".split())
_Chain = tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]
_ERRORS = (OSError, ValueError, RecursionError, MemoryError, OverflowError)
_BYTES = 32 << 20


def _require(ok):
    if not ok:
        raise ValueError("invalid or unstable compilation database input")


@dataclass(frozen=True, slots=True)
class _Pin:
    path: Path
    listing: bool
    binding: bytes
    stamp: tuple[int, ...]
    size: int
    digest: bytes


@dataclass(frozen=True, slots=True)
class DBProposal:
    profiles: tuple[CppSearch, ...]
    tu_chains: tuple[tuple[str, _Chain], ...]
    uncovered: tuple[str, ...]
    audits: tuple[tuple[str, int], ...]
    manual: tuple[tuple[str, int], ...]
    inputs: tuple[_Pin, ...] = field(repr=False, compare=False)
    examples: tuple[tuple[str, str], ...]
    status_code: int

    def verify_inputs(self) -> None:
        try:
            _require(self.status_code != 2)
            for pin in self.inputs:
                _require(_read(pin.path, pin.listing, pin.size)[0] == pin)
        except _ERRORS:
            raise ValueError("compilation database inputs changed") from None


@contextmanager
def _walk(path):
    fd = source_io.open_dir_nofollow(Path("/"), ())
    binding = sha256()
    try:
        for name in path.parts[1:]:
            child = source_io._child_dir(fd, name, create=False, mode=0o755)
            os.close(fd)
            fd = child
            binding.update(str(source_io._identity(os.fstat(fd))).encode())
        yield fd, binding.digest()
    finally:
        os.close(fd)


@contextmanager
def _directory(path):
    with _walk(path) as (fd, binding):
        yield fd, binding
    with _walk(path) as (_, current):
        _require(current == binding)


def _stamp(st):
    _require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and source_io._trusted(st))
    return st.st_dev, st.st_ino, st.st_mode, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def _read(path, listing, limit):
    _require(path.anchor == "/" and len(str(path).encode()) <= 4096 and not _has_control(str(path)))
    _require(all(p == ".." or is_layer_path(p) for p in path.parts[1:]))
    with _directory(path if listing else path.parent) as (parent, binding):
        if listing:
            names, files, digest = [], [], sha256()
            with os.scandir(parent) as entries:
                for entry in entries:
                    _require(len(names) < limit and is_layer_path(entry.name))
                    names.append(entry.name)
            for name in sorted(names):
                st = os.stat(name, dir_fd=parent, follow_symlinks=False)
                _require(stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode))
                digest.update(compact_json([name, st.st_dev, st.st_ino, st.st_mode]).encode())
                if stat.S_ISDIR(st.st_mode):
                    package = source_io._child_dir(parent, name, create=False, mode=0o755)
                    try:
                        _require(source_io._identity(st) == source_io._identity(os.fstat(package)))
                        leaf = "compile_commands.json"
                        try:
                            stamp = _stamp(os.stat(leaf, dir_fd=package, follow_symlinks=False))
                        except FileNotFoundError:
                            continue
                        _require(len(files) < 256)
                        digest.update(str(stamp).encode())
                        files.append(path / name / leaf)
                    finally:
                        os.close(package)
            stamp = source_io._identity(os.fstat(parent))
            return _Pin(path, True, binding, stamp, len(names), digest.digest()), files
        stamp = _stamp(os.stat(path.name, dir_fd=parent, follow_symlinks=False))
        _require(stamp[3] <= limit)
        fd = os.open(path.name, source_io._READ_FLAGS, dir_fd=parent)
        with os.fdopen(fd, "rb") as stream:
            _require(_stamp(os.fstat(fd)) == stamp)
            data = stream.read(stamp[3] + 1)
            _require(len(data) == stamp[3] and _stamp(os.fstat(fd)) == stamp)
        _require(_stamp(os.stat(path.name, dir_fd=parent, follow_symlinks=False)) == stamp)
        return _Pin(path, False, binding, stamp, len(data), sha256(data).digest()), data


# The recursive delimiter stack is bounded before descent. Limit each match
# to the row budget, even for an unterminated string or long whitespace run.
_SPACE = re.compile(rb'[ \r\n\t]*')
_STRING = re.compile(rb'"(?:[^"\\\x00-\x1f]++|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}))*+"')
_ATOM = re.compile(rb'true|false|null|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?')


def _preflight(data, remaining):
    def skip(i):
        return _SPACE.match(data, i, limit).end()

    def token(pattern, i):
        match = pattern.match(data, i, limit)
        _require(match)
        return match.end()

    def value(i, depth):
        _require(i < limit)
        ch = data[i]
        if ch not in b'[{':
            return token(_STRING if ch == ord('"') else _ATOM, i)
        _require(depth <= 32)
        end = ord('}') if ch == ord('{') else ord(']')
        i = skip(i + 1)
        if i < limit and data[i] == end:
            return i + 1
        while True:
            if end == ord('}'):
                i = skip(token(_STRING, i))
                _require(i < limit and data[i] == ord(':'))
                i = skip(i + 1)
            i = skip(value(i, depth + 1))
            _require(i < limit)
            if data[i] == end:
                return i + 1
            _require(data[i] == ord(','))
            i = skip(i + 1)

    limit = len(data)
    i = skip(0)
    _require(data[i:i+1] == b'[')
    i = skip(i + 1)
    rows = []
    while data[i:i+1] != b']':
        _require(data[i:i+1] == b'{' and remaining > 0)
        remaining -= 1
        limit = min(i + (256 << 10), len(data))
        end = value(i, 2)
        data[i:end].decode()
        rows.append((i, end))
        limit = len(data)
        i = skip(end)
        if data[i:i+1] == b']':
            break
        _require(data[i:i+1] == b',')
        i = skip(i + 1)
        _require(data[i:i+1] == b'{')
    _require(skip(i + 1) == len(data))
    return rows


def _object(pairs):
    row = dict(pairs)
    _require(len(row) == len(pairs))
    return row


def _validate(item):
    if isinstance(item, (dict, list)):
        for child in item:
            _validate(child)
            if isinstance(item, dict):
                _validate(item[child])
    elif isinstance(item, str):
        _require(not _has_control(item))
    elif isinstance(item, float):
        _require(math.isfinite(item))


_DECODER = json.JSONDecoder(object_pairs_hook=_object, parse_constant=float)


def _decode(text):
    row, end = _DECODER.raw_decode(text)
    _require(end == len(text))
    _validate(row)
    for key in ("directory", "file", "output"):
        path = row.get(key, "" if key == "output" else None)
        _require(isinstance(path, str) and (path or key == "output") and len(path.encode()) <= 4096)
    _require(("arguments" in row) != ("command" in row))
    if "arguments" in row:
        args = row["arguments"]
        _require(isinstance(args, list) and 0 < len(args) <= 4096 and args[0])
        _require(all(isinstance(arg, str) for arg in args) and sum(len(a.encode()) + 1 for a in args) <= 65536)
    else:
        cmd = row["command"]
        _require(isinstance(cmd, str) and 0 < len(cmd.encode()) <= 65536)
    return row


class _Manual(Exception):
    pass


def _accept(ok, reason="unsupported-option"):
    if not ok:
        raise _Manual(reason)


def _split(command):
    args, word, quote = [], None, ""
    for ch in command:
        _accept(ch not in "\\$`" and (quote or ch not in ";|&<>()*?[]{}!#~"), "shell")
        if not quote and ch == " ":
            if word is not None:
                args.append("".join(word))
                _require(len(args) <= 4096)
                word = None
            continue
        if word is None:
            word = []
        if ch == quote:
            quote = ""
        elif not quote and ch in "\"'":
            quote = ch
        else:
            word.append(ch)
    _accept(not quote, "shell")
    if word is not None:
        args.append("".join(word))
    _require(len(args) <= 4096)
    return args


_INERT = frozenset("""
-c -S -E -pipe -pthread -fPIC -fpic -fPIE -fpie -fexceptions -fno-exceptions -frtti -fno-rtti
-ffunction-sections -fdata-sections -MD -MMD -MP -w -Wall -Wextra -Werror -Wpedantic -pedantic
-g -g0 -g1 -g2 -g3 -ggdb -O0 -O1 -O2 -O3 -Os -Oz -Og -Ofast""".split())
_STD = {"c": r"(c|gnu)(89|90|99|11|17|18|2x|23)", "c++": r"(c|gnu)\+\+(98|03|11|14|17|20|2a|23|2b|26|2c)"}
_SEARCH = ("-iquote", "-I", "-isystem")


def _literal(path):
    return (len(path.encode()) <= 1024 and (path == "." or is_layer_path(path))
            and not set("*?[]").intersection(path) and not {".git", ".goodfence"}.intersection(path.split("/")))


def _fold(path):
    return normalize("NFC", path).casefold()


class _Import:
    def __init__(self, snap, mappings, scopes, unreal):
        self.snap, self.unreal = snap, unreal
        self.bindings = {str(snap.repo): "."}
        for mapping in mappings:
            src, _, dst = mapping.partition("=")
            _require(src.startswith("/") and not src.startswith("//") and src == posix.normpath(src))
            _require(len(src.encode()) <= 4096 and not _has_control(src) and "\\" not in src and _literal(dst))
            _require(all(posix.commonpath([_fold(src), _fold(key)]) not in (_fold(src), _fold(key))
                         for key in self.bindings))
            self.bindings[src] = dst
        self.prefixes = set(map(_fold, self.bindings))
        self.aliases = {}
        for path in chain(snap.all_repo_paths, snap.dirs, snap.blocked):
            key = _fold(path)
            if self.aliases.setdefault(key, path) != path:
                self.aliases[key] = None
        self.tus = {p for p in snap.eligible_paths if posix.splitext(p)[1].lower() in _TU}
        self.scope = {p for p in self.tus if not scopes or matches_any_glob(p, scopes)}
        self.manual, self.audit, self.samples = Counter(), Counter(), defaultdict(set)
        self.groups, self.pool, self.budget = {}, {}, 16 << 20
        if unreal:
            self.names = {_fold(posix.basename(p)) for p in self.aliases}
            self.owners = {posix.dirname(p) for p in snap.all_repo_paths
                           if re.fullmatch(r"[^/]+\.uproject|Plugins/.+/[^/]+\.uplugin", p)}

    def resolve(self, base, path):
        _require(len(path.encode()) <= 4096)
        _accept(path and not path.startswith("//") and "\\" not in path and not re.match("[A-Za-z]:", path), "path")
        host, mapped = "/", self.bindings.get("/")
        for part in posix.join(base, path).split("/"):
            if part in ("", "."):
                continue
            _accept(mapped not in self.snap.all_repo_paths, "non-directory")
            if part == "..":
                _accept(host != "/" and host not in self.bindings, "escape")
                host = posix.dirname(host)
                if mapped:
                    mapped = posix.dirname(mapped) or "."
                continue
            host = posix.join(host, part)
            if mapped:
                mapped = part if mapped == "." else mapped + "/" + part
            else:
                mapped = self.bindings.get(host)
                _accept(mapped or _fold(host) not in self.prefixes, "alias")
            if mapped:
                _accept(part.casefold() not in (".git", ".goodfence"), "metadata")
                _accept(mapped not in self.snap.blocked and self.aliases.get(_fold(mapped), mapped) == mapped, "alias")
        _require(len(host.encode()) <= 4096)
        return host, mapped

    def note(self, reason, value):
        self.audit[reason] += 1
        samples = self.samples[reason]
        samples.add(sha256(value.encode()).hexdigest()[:20])
        if len(samples) > 16:
            samples.remove(max(samples))

    def chain(self, args, cwd, source):
        _accept(args and all(not a.startswith("@") and not set("\\$`").intersection(a) for a in args), "expansion")
        driver = args[0]
        _require(len(driver.encode()) <= 4096)
        if "/" in driver:
            self.resolve(cwd, driver)
        _accept(not re.match(r"-|//|[A-Za-z]:|[A-Za-z_][A-Za-z_0-9]*=", driver) and re.fullmatch(
            r"(?:cc|c\+\+|gcc|g\+\+|clang|clang\+\+)(?:-[0-9]+(?:\.[0-9]+)*)?", posix.basename(driver)), "driver")
        dialect = "c" if source.endswith(".c") else "c++"
        roots, it = {}, iter(args[1:])
        sdk = omitted = found = False
        forced = 0
        for arg in it:
            if arg in _INERT:
                continue
            if arg.startswith(_SEARCH):
                flag = next(f for f in _SEARCH if arg.startswith(f))
                raw = arg[len(flag):] or next(it, "")
                _accept(raw and raw[0] not in "-@=" and (arg != flag or raw[0] != "/"), "search")
                host, root = self.resolve(cwd, raw)
                if root is None:
                    _accept(flag == "-isystem" and raw.startswith("/"), "external-root")
                    prefix = posix.join(host, "")
                    _accept(not any(p.startswith(prefix) for p in self.bindings), "external-root")
                    omitted = True
                    self.note("host-system", host)
                    continue
                _accept(flag != "-isystem" or not omitted, "shadowed-system")
                _accept(_literal(root) and ("" if root == "." else root) in self.snap.dirs, "missing-root")
                _accept(roots.get(root, flag) == flag, "cross-category")
                if root in roots:
                    self.audit["repeated-root"] += 1
                roots[root] = flag
            elif arg in ("-isysroot", "--sysroot") or arg.startswith(("-isysroot/", "--sysroot=/")):
                raw = next(it, "") if "/" not in arg else arg[arg.index("/"):]
                _accept(not sdk and raw.startswith("/"), "sdk")
                host, mapped = self.resolve(cwd, raw)
                _accept(mapped is None, "sdk")
                sdk = True
                self.note("host-sdk", host)
            elif arg == "-o" or arg.startswith(("-MF", "-MT", "-MQ")):
                raw = arg[3:] or next(it, "")
                _accept(raw and raw[0] not in "-@=")
                _accept(not re.match(r"//|[A-Za-z]:", raw))
                _require(len(raw.encode()) <= 4096)
            elif arg.startswith(("-D", "-U")):
                raw = arg[2:] or next(it, "")
                _accept(re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*(?:=.*)?", raw) and (arg[1] == "D" or "=" not in raw))
                self.audit["definition"] += 1
            elif arg == "-x":
                _accept(next(it, "") == dialect, "dialect")
            elif arg.startswith("-std="):
                _accept(re.fullmatch(_STD[dialect], arg[5:]), "dialect")
            elif arg == "-arch":
                _accept(next(it, "") in ("arm64", "x86_64"))
                self.audit["arch"] += 1
            elif re.fullmatch(r"-mmacosx-version-min=[0-9]+(?:\.[0-9]+){0,2}", arg):
                self.audit["macos-min"] += 1
            elif self.unreal and arg == "-include":
                raw = next(it, "")
                forced += 1
                name = posix.basename(raw)
                _accept(forced <= 4 and not raw.startswith(("-", "=")) and ".." not in raw.split("/")
                        and _fold(name) not in self.names and
                        re.fullmatch(r"(Definitions|SharedPCH)\.[A-Za-z0-9_.-]+\.h", name), "forced-header")
                host, rel = self.resolve(cwd, raw)
                _accept(raw.startswith("/") if rel is None else any(
                    rel.startswith(posix.join(owner, "Intermediate/Build/")) for owner in self.owners), "forced-header")
                self.note("forced-header", host)
            else:
                _accept(not found and not arg.startswith("-") and self.resolve(cwd, arg)[0] == source)
                found = True
        _accept(found, "missing-source")
        chain = tuple(tuple(p for p in roots if roots[p] == flag) for flag in _SEARCH)
        _accept(max(map(len, chain)) <= 256, "root-limit")
        return chain

    def intern(self, path):
        if path not in self.pool:
            self.budget -= len(path.encode())
            _require(self.budget >= 0)
            self.pool[path] = path
        return self.pool[path]

    def reduce(self, parent, row):
        self.audit["rows"] += 1
        outside = False
        try:
            cwd, _ = self.resolve(parent, row["directory"])
            source, tu = self.resolve(cwd, row["file"])
            _accept(tu in self.tus and _literal(tu) and _is_selector(tu), "unbound-tu")
            outside = tu not in self.scope
            if outside:
                self.audit["outside-scope"] += 1
            args = row["arguments"] if "arguments" in row else _split(row["command"])
            chain = self.chain(args, cwd, source)
            if outside:
                return
            _accept(not row.keys() - {"directory", "file", "output", "arguments", "command"}, "unknown-field")
        except _Manual as exc:
            if not outside:
                self.manual[str(exc)] += 1
            return
        if self.manual["chain-limit"]:
            return
        if chain not in self.groups:
            if len(self.groups) == 256:
                self.manual["chain-limit"] += 1
                self.groups.clear()
                self.audit.pop("duplicates", None)
                return
            chain = tuple(tuple(map(self.intern, category)) for category in chain)
            self.groups[chain] = set()
        if tu in self.groups[chain]:
            self.audit["duplicates"] += 1
        self.groups[chain].add(self.intern(tu))

    def finish(self, pins):
        pairs = tuple(sorted((path, chain) for chain, paths in self.groups.items() for path in paths))
        covered = {path for path, _ in pairs}
        uncovered = tuple(sorted(map(self.intern, self.scope - covered)))
        if not covered:
            self.manual["no-coverage"] += 1
        self.audit.update(tus=len(self.tus), scope=len(self.scope), uncovered=len(uncovered),
                          variants=len(pairs), additional_variants=len(pairs) - len(covered))
        profiles = []
        if pairs:
            try:
                profiles = _profiles(self.snap.all_repo_paths, self.groups, self.intern)
            except _Manual as exc:
                self.manual[str(exc)] += 1
        samples = tuple(sorted((reason, value) for reason, values in self.samples.items() for value in values))
        proposal = DBProposal(tuple(profiles), pairs, uncovered, tuple(sorted(self.audit.items())),
                              tuple(sorted(self.manual.items())), tuple(pins), samples, int(bool(self.manual or uncovered)))
        self.snap.verify()
        proposal.verify_inputs()
        return proposal


def _profiles(paths, groups, intern):
    # For each exact-case extension, subtree members occupy one sorted range.
    by_ext, local = defaultdict(list), defaultdict(list)
    for path in sorted(paths):
        ext = posix.splitext(path)[1]
        if ext.lower() in _TU:
            by_ext[ext].append(path)
            local[posix.dirname(path), ext].append(path)

    def members(selector):
        if "*" not in selector:
            return (selector,)
        prefix, ext = selector.rsplit("*", 1)
        if not prefix.endswith("**/"):
            return local[prefix.rstrip("/"), ext]
        prefix = prefix[:-3]
        index = by_ext[ext]
        if not prefix:
            return index
        return index[bisect_left(index, prefix):bisect_left(index, prefix[:-1] + "0")]

    def select(prefix, ext, subset):
        if len(subset) < 2:
            yield from subset
            return
        recursive = prefix + "**/*" + ext
        if len(recursive.encode()) <= 1024 and len(members(recursive)) == len(subset):
            yield recursive
            return
        children = defaultdict(list)
        for path in subset:
            part, slash, _ = path[len(prefix):].partition("/")
            children[part + "/" if slash else ""].append(path)
        direct = children.pop("", [])
        simple = prefix + "*" + ext
        if len(direct) >= 2 and len(simple.encode()) <= 1024 and len(members(simple)) == len(direct):
            yield simple
        else:
            yield from direct
        for child, subset in sorted(children.items()):
            yield from select(prefix + child, ext, subset)

    profiles, ids = [], set()
    for chain, subset in groups.items():
        digest = sha256(compact_json(chain).encode()).hexdigest()[:20]
        _accept(digest not in ids, "digest-collision")
        ids.add(digest)
        extensions = defaultdict(list)
        for path in subset:
            extensions[posix.splitext(path)[1]].append(path)
        selectors = sorted(intern(s) for ext, paths in extensions.items() for s in select("", ext, paths))
        expanded = {p for s in selectors for p in members(s) if p == s or _match_glob_pattern(p, s)}
        _require(expanded == subset)
        quote, include, system = chain
        for i in range(0, len(selectors), 256):
            _accept(len(profiles) < 256, "profile-limit")
            key = f"db-{digest}-{i // 256 + 1:03}"
            profiles.append(CppSearch(key, tuple(selectors[i:i+256]), include, quote, system))
    return sorted(profiles, key=lambda p: p.id)


def import_db(snapshot, *, dbs, colcon, mappings, scopes, unreal=False) -> DBProposal:
    """Return a redacted, immutable proposal. Status 2 never carries partial policy."""
    try:
        _require((dbs or colcon) and max(map(len, (dbs, colcon, mappings, scopes))) <= 256)
        _require(not (scopes and unreal) and all(_is_selector(s) and len(s.encode()) <= 1024 for s in scopes))
        state = _Import(snapshot, mappings, tuple(scopes), unreal)
        files = [Path(p).absolute() for p in dbs]
        pins, seen = [], set()
        remaining = 100000
        for root in sorted(Path(p).absolute() for p in colcon):
            pin, discovered = _read(root, True, remaining)
            remaining -= pin.size
            _require(pin.stamp not in seen and len(files) + len(discovered) <= 256)
            seen.add(pin.stamp)
            pins.append(pin)
            files.extend(discovered)
            if not discovered:
                state.manual["empty-discovery"] += 1
        state.audit["databases"] = len(files)
        remaining = _BYTES
        for path in sorted(files):
            pin, data = _read(path, False, remaining)
            _require(pin.stamp[:2] not in seen)
            seen.add(pin.stamp[:2])
            pins.append(pin)
            remaining -= len(data)
            parent = posix.normpath(str(path.parent))
            for start, end in _preflight(data, 100000 - state.audit["rows"]):
                state.reduce(parent, _decode(data[start:end].decode()))
            del data
        return state.finish(pins)
    except _ERRORS:
        return DBProposal((), (), (), (), (("invalid-input", 1),), (), (), 2)
