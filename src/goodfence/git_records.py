"""Strict, lossless decoders for bounded Git evidence."""

import os
import struct

MAX_GIT_BYTES, MAX_GIT_ENTRIES, MAX_GIT_STDERR_BYTES = 128 * 1024**2, 100_000, 65_536
MAX_GIT_AUX_BYTES, MAX_GIT_ARG_BYTES = 1024**2, 96 * 1024

Change = tuple[str, str, str]
_HEX_BYTES, _DIGIT_BYTES = b"0123456789abcdef", b"0123456789"
_TYPES = {b"100644": b"blob", b"100755": b"blob", b"120000": b"blob", b"160000": b"commit", b"040000": b"tree"}
_RAW_MODES = frozenset({b"000000", *_TYPES})
_INDEX_MODES = frozenset({0o100644, 0o100755, 0o120000, 0o160000})
_SAFE_INDEX_EXTS = frozenset({b"TREE", b"REUC", b"UNTR", b"EOIE", b"IEOT", b"FSMN"})

class Comparison(tuple):
    """Immutable worktree or tree-to-tree Git comparison snapshot."""

    __slots__ = ()
    _fields = ("base_oid", "candidate_tree_oid", "tracked", "staged", "untracked")

    def __new__(cls, base_oid, candidate_tree_oid, tracked, staged, untracked):
        return tuple.__new__(cls, (base_oid, candidate_tree_oid, tracked, staged, untracked))

for _idx, _fld in enumerate(Comparison._fields):
    setattr(Comparison, _fld, property(lambda s, i=_idx: s[i]))

def _is_scored(s: bytes) -> bool:
    return len(s) == 4 and s[0] in (82, 67) and (s[1:] == b"100" or (s[1] == 48 and 48 <= s[2] <= 57 and 48 <= s[3] <= 57))

def _is_hex(raw: bytes, lo: int, hi: int) -> bool:
    return lo <= len(raw) <= hi and not raw.translate(None, _HEX_BYTES)

class GitRecordError(ValueError):
    """Git returned incomplete, excessive or unsupported evidence."""
    path = "."

def check_diagnostics(stderr: bytes) -> None:
    if not stderr:
        return
    if len(stderr) > MAX_GIT_STDERR_BYTES or b"\0" in stderr or not stderr.endswith(b"\n"):
        raise GitRecordError("invalid or truncated Git diagnostics")
    try:
        lines = stderr.decode("utf-8").splitlines()
    except UnicodeDecodeError as exc:
        raise GitRecordError("invalid Git diagnostic encoding") from exc
    for line in lines:
        if "open directory" in line or "read directory" in line or "unable to read" in line:
            raise GitRecordError(line)
        if not line.startswith("warning: ") or not line[9:].strip():
            raise GitRecordError("unexpected Git diagnostic")

def _fields(raw, limit, width=1, label="Git output"):
    if not raw:
        return []
    if len(raw) > MAX_GIT_BYTES:
        raise GitRecordError(f"{label} exceeds byte limit")
    if raw.count(b"\0") > width * limit:
        raise GitRecordError(f"{label} exceeds {limit} entries")
    if not raw.endswith(b"\0"):
        raise GitRecordError("unterminated Git output")
    fields = raw.split(b"\0")
    fields.pop()
    if b"" in fields:
        raise GitRecordError("empty Git field")
    return fields

def validate_path(path: bytes) -> None:
    """Only enforce Git component boundaries. All other filename bytes are literal."""
    if not path or path[0] == 47 or path[-1] == 47 or b"//" in path or b"\0" in path:
        raise GitRecordError("invalid Git path")
    if (path[0] == 46 or b"/." in path) and any(p in (b".", b"..") for p in path.split(b"/")):
        raise GitRecordError("invalid Git traversal component")

def _path(raw):
    validate_path(raw)
    return raw.decode("utf-8", "surrogateescape")

def decode_name_status(raw: bytes, *, max_entries: int = MAX_GIT_ENTRIES) -> tuple[Change, ...]:
    fields = iter(_fields(raw, max_entries, 3))
    changes = []
    for status in fields:
        if len(changes) >= max_entries:
            raise GitRecordError(f"Git diff exceeds {max_entries} entries")
        old = _path(next(fields, b""))
        if status in (b"A", b"D", b"M", b"T"):
            new = old
        elif _is_scored(status):
            new = _path(next(fields, b""))
            if old == new:
                raise GitRecordError("identical Git rename or copy endpoints")
        else:
            raise GitRecordError("unsupported Git status")
        changes.append((status.decode("ascii"), old, new))
    return tuple(changes)

def decode_untracked(raw: bytes, *, max_entries: int = MAX_GIT_ENTRIES) -> frozenset[str]:
    return frozenset(map(_path, _fields(raw, max_entries)))

_DEVICES = {"con", "prn", "aux", "nul", "conin$", "conout$", "clock$",
            *(f"{dev}{n}" for dev in ("com", "lpt") for n in range(10))}

_SOURCE_SUFFIXES = tuple((".py .rs .c .cc .cpp .cxx .h .hh .hpp .cs .swift .kt .kts .js .jsx .ts .tsx .mjs .cjs .mts .cts "
                          ".wgsl .wesl .hlsl .hlsli .ush .usf .fxh .cginc .compute .gdshader .gdshaderinc "
                          ".sh .bash .ps1 .psm1 .psd1").split())

def source_path(path):
    return path.lower().endswith((*_SOURCE_SUFFIXES, ".uproject", ".uplugin")) or path.rpartition("/")[2] == "Cargo.toml"

def monitored_path(raw):
    path = os.fsdecode(raw).casefold()
    return (path.startswith(".goodfence/") or path.endswith(_SOURCE_SUFFIXES)
            or path.rpartition("/")[2] in ("cargo.toml", "cargo.lock", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "uv.lock"))

def validate_portable_paths(paths):
    """Reject ambiguous components, including aliases of directories with disjoint leaves."""
    import unicodedata
    siblings = {}
    for raw in paths:
        path = raw.decode("utf-8", "surrogateescape") if isinstance(raw, bytes) else raw
        parent = 0
        for part in path.split("/"):
            key = unicodedata.normalize("NFKC", part).casefold()
            stem = key.partition(".")[0].rstrip(" ")
            suffix = stem.rpartition("~")[2]
            if (not key or key.endswith((" ", ".")) or key == ".git" or stem in _DEVICES
                    or ":" in key or "/" in key or "\\" in key
                    or ("~" in stem and suffix.isdecimal())):
                raise GitRecordError(f"nonportable Git path {path!r}")
            original, parent = siblings.setdefault((parent, key), (part, len(siblings) + 1))
            if original != part:
                error = GitRecordError(f"Git path collision {original!r} with {part!r} in {path!r}")
                error.path = path
                raise error

def decode_tree(raw: bytes, *, max_entries: int = MAX_GIT_ENTRIES) -> dict[bytes, tuple[str, str, str]]:
    entries = {}
    width = None
    for record in _fields(raw, max_entries, label="git ls-tree"):
        metadata, _, path = record.partition(b"\t")
        validate_path(path)
        mode, _, rest = metadata.partition(b" ")
        kind, _, oid = rest.partition(b" ")
        if _TYPES.get(mode) != kind or len(oid) not in (40, 64) or oid.translate(None, _HEX_BYTES) or path in entries:
            raise GitRecordError("invalid git ls-tree record")
        if width is not None and len(oid) != width:
            raise GitRecordError("inconsistent Git object format")
        width = len(oid)
        entries[path] = mode.decode("ascii"), kind.decode("ascii"), oid.decode("ascii")
    validate_portable_paths(entries)
    return entries

def decode_raw_numstat(raw: bytes, *, max_entries: int = MAX_GIT_ENTRIES) -> tuple[Change, ...]:
    """Decode `git diff --raw --numstat -z`, dropping stat-dirty `M` entries absent from numstat."""
    tokens = _fields(raw, max_entries, 6, label="Git diff")
    changes: list[Change] = []
    seen_single: set[str] = set()
    seen_pair: set[tuple[str, str]] = set()
    confirmed_m: set[str] = set()
    i, n = 0, len(tokens)
    while i < n and tokens[i].startswith(b":"):
        if len(changes) >= max_entries:
            raise GitRecordError(f"Git diff exceeds {max_entries} entries")
        parts = tokens[i][1:].split(b" ")
        if len(parts) != 5:
            raise GitRecordError("invalid Git raw diff header")
        mode_a, mode_b, oid_a, oid_b, status = parts
        if mode_a not in _RAW_MODES or mode_b not in _RAW_MODES or not (_is_hex(oid_a, 4, 64) and _is_hex(oid_b, 4, 64)):
            raise GitRecordError("invalid Git raw diff metadata")
        if status in (b"A", b"D", b"M", b"T"):
            if i + 1 >= n:
                raise GitRecordError("truncated Git raw diff record")
            old = new = _path(tokens[i + 1])
            seen_single.add(new)
            if status == b"M" and (mode_a != mode_b or (oid_b.strip(b"0") and oid_b != oid_a)):
                confirmed_m.add(new)
            i += 2
        elif _is_scored(status):
            if i + 2 >= n:
                raise GitRecordError("truncated Git raw rename record")
            old = _path(tokens[i + 1])
            new = _path(tokens[i + 2])
            if old == new:
                raise GitRecordError("identical Git rename or copy endpoints")
            seen_pair.add((old, new))
            i += 3
        else:
            raise GitRecordError("unsupported Git status")
        changes.append((status.decode("ascii"), old, new))
    while i < n:
        parts = tokens[i].split(b"\t", 2)
        if len(parts) != 3 or any(p != b"-" and (not p or p.translate(None, _DIGIT_BYTES)) for p in parts[:2]):
            raise GitRecordError("invalid Git numstat record")
        if parts[2] == b"":
            if i + 2 >= n:
                raise GitRecordError("truncated Git numstat rename record")
            pair = (_path(tokens[i + 1]), _path(tokens[i + 2]))
            if pair not in seen_pair:
                raise GitRecordError("unexpected Git numstat rename record")
            i += 3
        else:
            path = _path(parts[2])
            if path not in seen_single:
                raise GitRecordError("unexpected Git numstat record")
            confirmed_m.add(path)
            i += 1
    return tuple(entry for entry in changes if entry[0] != "M" or entry[2] in confirmed_m)

def validate_git_index(raw: bytes, *, oid_len: int, max_entries: int = MAX_GIT_ENTRIES) -> list[bytes]:
    """Validate a binary Git index (v2/v3/v4) for unsupported flags, stages, modes, paths, and extensions."""
    if len(raw) > MAX_GIT_BYTES:
        raise GitRecordError("Git index exceeds byte limit")
    end_limit = len(raw) - oid_len
    if oid_len not in (20, 32) or end_limit < 12:
        raise GitRecordError("unsupported Git index entry")
    sig, ver, count = struct.unpack_from(">4sII", raw, 0)
    if sig != b"DIRC" or ver not in (2, 3, 4):
        raise GitRecordError("unsupported Git index entry")
    if count > max_entries:
        raise GitRecordError(f"Git index exceeds {max_entries} entries")
    mf_unpack = struct.Struct(f">24xI{12 + oid_len}xH").unpack_from
    unpack_h = struct.Struct(">H").unpack_from
    hdr_base = 42 + oid_len
    bad_mask = 0xF000 if ver == 2 else 0xB000
    find, allowed, pos, prev_path = raw.find, _INDEX_MODES, 12, b""
    paths = []
    for _ in range(count):
        if pos + hdr_base > end_limit:
            raise GitRecordError("unsupported Git index entry")
        mode, flags = mf_unpack(raw, pos)
        if mode not in allowed or flags & bad_mask:
            raise GitRecordError("unsupported Git index entry")
        p = pos + hdr_base
        if flags & 0x4000:
            if p + 2 > end_limit or unpack_h(raw, p)[0] & ~0x2000:
                raise GitRecordError("unsupported Git index entry")
            p += 2
        if ver == 4:
            strip = 0
            while True:
                if p >= end_limit or strip > len(prev_path):
                    raise GitRecordError("unsupported Git index entry")
                byte, p = raw[p], p + 1
                strip = (strip << 7) | (byte & 0x7F)
                if not byte & 0x80:
                    break
                strip += 1
            if strip > len(prev_path):
                raise GitRecordError("unsupported Git index entry")
            prev_path = prev_path[:len(prev_path) - strip]
        nul = find(b"\0", p, end_limit)
        if nul < 0 or (ver != 4 and (flags & 4095) not in (4095, nul - p)):
            raise GitRecordError("unsupported Git index entry")
        path = prev_path + raw[p:nul]
        if not path:
            raise GitRecordError("unsupported Git index entry")
        validate_path(path)
        paths.append(path)
        if ver == 4:
            prev_path, pos = path, nul + 1
        else:
            pos += (nul - pos + 8) & ~7
    while pos < end_limit:
        if pos + 8 > end_limit:
            raise GitRecordError("unsupported Git index entry")
        esig, esize = struct.unpack_from(">4sI", raw, pos)
        pos += 8 + esize
        if pos > end_limit or esig not in _SAFE_INDEX_EXTS:
            raise GitRecordError("unsupported Git index entry")
    if pos != end_limit:
        raise GitRecordError("unsupported Git index entry")
    validate_portable_paths(paths)
    return paths

def config_rows(raw):
    """Parse a bounded, single-line subset before Git can resolve includes or run drivers."""
    if b"\0" in raw:
        raise GitRecordError("invalid Git config")
    section = sub = ""
    for line in raw.removeprefix(b"\xef\xbb\xbf").decode("utf-8", "surrogateescape").split("\n"):
        line = line.strip(" \t\r")
        if not line or line.startswith(("#", ";")):
            continue
        if line.endswith("\\") or "\r" in line:
            raise GitRecordError("unsupported multiline Git config")
        if line.startswith("["):
            header, close, tail = line[1:].partition("]")
            if not close or not tail.lstrip(" \t").startswith(("#", ";")) and tail.strip(" \t"):
                raise GitRecordError("invalid Git config header")
            section, quote, sub = header.partition('"')
            if quote:
                if not section.endswith((" ", "\t")) or not sub.endswith('"') or '"' in sub[:-1] or "\\" in sub:
                    raise GitRecordError("unsupported Git config subsection")
                section, sub = section.rstrip(" \t").lower(), sub[:-1]
            else:
                section, _, sub = section.lower().partition(".")
            if not section.isascii() or not section.replace("-", "").isalnum():
                raise GitRecordError("invalid Git config section")
            if section in ("include", "includeif"):
                raise GitRecordError("Git config includes are forbidden")
            continue
        key, eq, value = line.partition("=")
        key = key.strip(" \t").lower()
        if not section or not key.isascii() or not key.replace("-", "").isalnum():
            raise GitRecordError("invalid Git config key")
        yield section, sub, key, value.strip() if eq else "true"

def ambient_paths():
    home = os.environ.get("HOME", "")
    xdg = os.environ.get("XDG_CONFIG_HOME") or os.path.join(home, ".config")
    if not os.path.isabs(home) or not os.path.isabs(xdg):
        return ()  # Git children must use isolated configuration without absolute roots.
    return "/etc/gitconfig", os.path.join(xdg, "git/config"), os.path.join(home, ".gitconfig")

def audit_git_admin(common, admin, read_at):
    for path in ambient_paths():
        try:
            raw, _ = read_at(None, path, 65536)
        except FileNotFoundError:
            continue
        # Consume the whole file before Git can follow an include, even after a direct setting.
        tuple(config_rows(raw))
    if "GIT_ALTERNATE_OBJECT_DIRECTORIES" in os.environ:
        raise GitRecordError("Git object alternates are forbidden")
    for leaf in ("alternates", "http-alternates"):
        try:
            os.lstat(os.path.join(common, "objects", "info", leaf))
        except FileNotFoundError:
            continue
        raise GitRecordError("Git object alternates are forbidden")
    drivers, values = set(), {}
    for root, name in ((common, "config"), (admin, "config.worktree")):
        fd = os.open(root, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            raw, _ = read_at(fd, name, 65536)
        except FileNotFoundError:
            continue
        finally:
            os.close(fd)
        for section, sub, key, value in config_rows(raw):
            pair = section + "." + key
            value = value.split("#", 1)[0].split(";", 1)[0].strip().lower()
            if len(value) >= 2 and value.startswith('"') and value.endswith('"'):
                value = value[1:-1]
            if (pair in ("core.hookspath", "diff.external", "merge.driver", "diff.command", "diff.textconv")
                    or pair == "core.fsmonitor" and value not in ("true", "false", "yes", "no", "on", "off", "1", "0")
                    or section == "extensions" and (sub or key not in ("objectformat", "refstorage", "worktreeconfig",
                                                                      "noop", "preciousobjects", "relativeworktrees"))):
                raise GitRecordError(f"unsupported local Git config {pair}")
            if section == "filter" and sub:
                drivers.add(sub)
            if not sub and pair in ("core.sparsecheckout", "core.sparsecheckoutcone", "core.splitindex", "index.sparse",
                                    "core.bare", "core.excludesfile", "core.autocrlf", "core.filemode", "core.ignorecase",
                                    "core.repositoryformatversion", "extensions.objectformat", "extensions.refstorage"):
                values[pair] = value
    overrides = {f"filter.{name}.{key}": val for name in sorted(drivers)
                 for key, val in (("clean", ""), ("smudge", ""), ("process", ""), ("required", "false"))}
    return values, overrides

def structural_entries(comparison: Comparison) -> list[Change]:
    """Project the net comparison, excluding the independent staged view."""
    changes = list(comparison.tracked)
    seen = {new for _, _, new in changes}
    return changes + [("A", path, path) for path in sorted(comparison.untracked - seen)]

def hex_target(repo, ref, run):
    """Resolve object prefixes independently of Git's preference for named refs."""
    rc, raw, _ = run(repo, ["rev-parse", "--disambiguate=" + ref.lower()])
    ids = set(raw.splitlines())
    if rc or len(ids) > 1:
        return []
    names = {f"refs/{ns}/{ref}" for ns in ("heads", "tags", "remotes")}
    rc, raw, _ = run(repo, ["for-each-ref", "--format=%(refname)", *sorted(names)])
    named = names.intersection(raw.splitlines())
    return [] if rc or len(named) > 1 else sorted(ids | named)
